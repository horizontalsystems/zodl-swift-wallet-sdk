//
//  QuantumSafeReceiversFFITests.swift
//  OfflineTests
//

import XCTest
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

/// `provisionQuantumSafeReceivers` through the real rust backend. The account UUID and the seed reach
/// `zcashlc_provision_pq_receivers` as adjacent byte pointers, so a call that swaps them still compiles and a mocked
/// backend cannot tell. Only the account's own seed being accepted, and another one refused, shows that each argument
/// arrives where the rust side reads it. The rust tests cover the provisioning itself.
final class QuantumSafeReceiversFFITests: XCTestCase {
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

    func testTheAccountsOwnSeedProvisionsItsReceiversAndAnotherSeedIsRefused() async throws {
        guard case .success = try await rustBackend.initDataDb(seed: nil) else {
            return XCTFail("initDataDb did not succeed")
        }
        let treeState = CheckpointSourceFactory.fromBundle(for: .testnet).latestKnownCheckpoint().treeState()
        _ = try await rustBackend.createAccount(
            seed: Environment.seedBytes,
            treeState: treeState,
            recoverUntil: nil,
            name: "seed",
            keySource: nil
        )
        let accounts = try await rustBackend.listAccounts()
        let account = try XCTUnwrap(accounts.first?.id)

        try await rustBackend.provisionQuantumSafeReceivers(
            accountUUID: account,
            seed: WalletSeed(bytes: Environment.seedBytes)
        )

        do {
            try await rustBackend.provisionQuantumSafeReceivers(
                accountUUID: account,
                seed: WalletSeed(bytes: [UInt8](repeating: 7, count: 32))
            )
            XCTFail("Expected ZRUST0184")
        } catch {
            XCTAssertEqual(error as? ZcashError, .rustProvisionQuantumSafeReceiversSeedMismatch)
        }
    }
}
