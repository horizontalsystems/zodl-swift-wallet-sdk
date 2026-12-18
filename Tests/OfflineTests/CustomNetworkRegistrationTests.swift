//
//  CustomNetworkRegistrationTests.swift
//  ZODLSwiftWalletSDK
//
//  A custom network the Rust core refuses is a typed error, and the Sapling activation of a custom
//  network follows the activation order of the Rust core.
//

import XCTest
@testable import TestUtils
@_spi(Testing) @testable import ZODLSwiftWalletSDK

final class CustomNetworkRegistrationTests: XCTestCase {
    /// The heights `MigrationFFITests` and `RegtestActivationHeightsTests` register for the regtest slot.
    /// Registration is process-global and a conflicting re-registration asserts in `Initializer` and
    /// `OrchardMigration`, so every test here starts and ends with this registration in place, which keeps
    /// every registering suite independent of run order.
    private let sharedHeights = NetworkActivationHeights(
        overwinter: 1,
        sapling: 1,
        blossom: 1,
        heartwood: 1,
        canopy: 1,
        nu5: 100,
        nu6: 200
    )

    override func setUp() {
        super.setUp()
        ZcashRustBackend.setCustomNetwork(base: .regtest, sharedHeights)
    }

    override func tearDown() {
        ZcashRustBackend.setCustomNetwork(base: .regtest, sharedHeights)
        super.tearDown()
    }

    private let backwardsHeights = NetworkActivationHeights(
        overwinter: 1,
        sapling: 1,
        blossom: 1,
        heartwood: 1,
        canopy: 1,
        nu5: 100,
        nu6: 50
    )

    // MARK: - Registration result

    func testRegistrationReportsRegisteredReplacedAndRefused() {
        let first = NetworkActivationHeights(overwinter: 1, sapling: 1, blossom: 1, heartwood: 1, canopy: 1, nu5: 300)
        let second = NetworkActivationHeights(overwinter: 1, sapling: 1, blossom: 1, heartwood: 1, canopy: 1, nu5: 301)

        // The registration is process-global: whichever one an earlier test left may be replaced here.
        ZcashRustBackend.setCustomNetwork(base: .regtest, first)
        XCTAssertEqual(ZcashRustBackend.setCustomNetwork(base: .regtest, first), .registered)
        XCTAssertEqual(ZcashRustBackend.setCustomNetwork(base: .regtest, second), .replaced)
        XCTAssertEqual(ZcashRustBackend.setCustomNetwork(base: .regtest, backwardsHeights), .refused)
        // The refusal registered nothing: the same registration as before still reads as clean.
        XCTAssertEqual(ZcashRustBackend.setCustomNetwork(base: .regtest, second), .registered)
    }

    // MARK: - prepare

    func testPrepareThrowsWhenTheCustomNetworkIsRefused() async throws {
        let initializer = makeInitializer(network: ZcashNetworkBuilder.regtest(activationHeights: backwardsHeights))

        XCTAssertEqual(initializer.customNetworkRefusal, ZcashError.customNetworkActivationOrder)

        let synchronizer = SDKSynchronizer(initializer: initializer)
        do {
            _ = try await synchronizer.prepare(with: Environment.seedBytes, walletBirthday: 123000, name: "", keySource: nil)
            XCTFail("prepare is expected to throw")
        } catch {
            XCTAssertEqual(error as? ZcashError, ZcashError.customNetworkActivationOrder)
        }
    }

    func testSlipstreamPrepareThrowsWhenTheCustomNetworkIsRefused() async throws {
        let initializer = makeInitializer(network: ZcashNetworkBuilder.regtest(activationHeights: backwardsHeights))

        let synchronizer = SlipstreamSynchronizer(initializer: initializer)
        do {
            _ = try await synchronizer.prepare(with: Environment.seedBytes, walletBirthday: 123000, name: "", keySource: nil)
            XCTFail("prepare is expected to throw")
        } catch {
            XCTAssertEqual(error as? ZcashError, ZcashError.customNetworkActivationOrder)
        }
    }

    func testAnAcceptedCustomNetworkHasNoRefusal() {
        let initializer = makeInitializer(network: ZcashNetworkBuilder.regtest(activationHeights: sharedHeights))

        XCTAssertNil(initializer.customNetworkRefusal)
    }

    func testTheErrorHasItsCodeAndNoHeightsInItsMessage() {
        XCTAssertEqual(ZcashError.customNetworkActivationOrder.code, .customNetworkActivationOrder)
        XCTAssertEqual(ZcashErrorCode.customNetworkActivationOrder.rawValue, "ZINIT0007")
        XCTAssertFalse(ZcashError.customNetworkActivationOrder.message.contains(where: \.isNumber))
    }

    // MARK: - OrchardMigration

    func testMigrationProgressThrowsWhenTheCustomNetworkIsRefused() async throws {
        let storageDirectory = FileManager.default.temporaryDirectory.appendingPathComponent(
            "CustomNetworkRegistrationTests-\(UUID().uuidString)",
            isDirectory: true
        )
        defer { try? FileManager.default.removeItem(at: storageDirectory) }

        let migration = OrchardMigration(
            config: OrchardMigration.Config(
                dataDbURL: storageDirectory.appendingPathComponent("data.db"),
                fsBlockDbRoot: storageDirectory.appendingPathComponent("fs_cache", isDirectory: true),
                spendParamsURL: storageDirectory.appendingPathComponent("sapling-spend.params"),
                outputParamsURL: storageDirectory.appendingPathComponent("sapling-output.params"),
                network: ZcashNetworkBuilder.regtest(activationHeights: backwardsHeights),
                accountUUID: AccountUUID(id: [UInt8](repeating: 9, count: 16)),
                torDirURL: storageDirectory.appendingPathComponent("tor", isDirectory: true),
                generalStorageURL: storageDirectory,
                upgradeGateBypass: MigrationUpgradeGateBypass(),
                submissionHeight: { _ in 4_000_000 },
                loggingPolicy: .noLogging
            )
        )

        do {
            _ = try await migration.migrationProgress()
            XCTFail("migrationProgress is expected to throw")
        } catch {
            XCTAssertEqual(error as? ZcashError, ZcashError.customNetworkActivationOrder)
        }
    }

    // MARK: - Sapling activation

    func testSaplingActivationIsTheSaplingHeightWhenSet() {
        let heights = NetworkActivationHeights(sapling: 5, nu5: 100)

        XCTAssertEqual(heights.saplingActivation, 5)
        XCTAssertEqual(ZcashNetworkBuilder.regtest(activationHeights: heights).saplingActivationHeight, 5)
        XCTAssertEqual(regtestFloor(heights), 5)
    }

    func testSaplingActivationFollowsTheNextUpgradeWithAHeight() {
        let heights = NetworkActivationHeights(nu5: 100)

        XCTAssertEqual(heights.saplingActivation, 100)
        XCTAssertEqual(ZcashNetworkBuilder.regtest(activationHeights: heights).saplingActivationHeight, 100)
        XCTAssertEqual(regtestFloor(heights), 100)
        XCTAssertEqual(NetworkActivationHeights(nu6_3: 40, nu8: 90).saplingActivation, 40)
    }

    func testSaplingActivationFallsBackToOneWhenNoUpgradeHasAHeight() {
        let heights = NetworkActivationHeights()

        XCTAssertNil(heights.saplingActivation)
        XCTAssertEqual(ZcashNetworkBuilder.regtest(activationHeights: heights).saplingActivationHeight, 1)
        XCTAssertEqual(regtestFloor(heights), 1)
    }

    // MARK: - Helpers

    private func regtestFloor(_ heights: NetworkActivationHeights) -> BlockHeight {
        CheckpointSourceFactory.fromBundle(for: .regtest, regtestActivationHeights: heights).saplingActivation.height
    }

    private func makeInitializer(network: ZcashNetwork) -> Initializer {
        let directory = URL(fileURLWithPath: "/some/valid/path/to/directory")
        let file = URL(fileURLWithPath: "/some/valid/path/to.file")

        return Initializer(
            cacheDbURL: nil,
            fsBlockDbRoot: directory,
            generalStorageURL: directory,
            dataDbURL: file,
            torDirURL: directory,
            endpoint: LightWalletEndpointBuilder.default,
            network: network,
            spendParamsURL: file,
            outputParamsURL: file,
            saplingParamsSourceURL: .default,
            alias: .default,
            loggingPolicy: .default(.debug),
            isTorEnabled: false,
            isExchangeRateEnabled: false
        )
    }
}
