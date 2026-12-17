//
//  UTXOFetcherPostQuantumTests.swift
//
//  Verifies how `UTXOFetcherImpl.fetch` refreshes the unspent coins of the wallet's post-quantum receivers after its
//  legacy refresh: only from a server that supports it, with the query the wallet plans, again for the receivers that
//  storing coins made the wallet watch, and never failing the legacy refresh.
//

import os
import XCTest
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

/// NU8's activation height on testnet.
private let nu8: UInt64 = 4_726_000

/// A legacy query the server was asked.
private struct LegacyRequest: Sendable {
    let addresses: [String]
    let startHeight: BlockHeight
    let mode: ServiceMode
}

/// The indexes of the legacy coins a fetch reported, which a task can hand back.
private struct LegacyOutcome: Equatable, Sendable {
    let inserted: [Int]
    let skipped: [Int]
}

/// What the server was asked and the wallet was given to store. The generated mock closures are not isolated.
private struct Seen: Sendable {
    var legacyRequests: [LegacyRequest] = []
    var postQuantumRequests: [(request: GetAddressUtxosArg, mode: ServiceMode)] = []
    var infoModes: [ServiceMode] = []
    var plans = 0
    var plannedAccounts: [AccountUUID] = []
    var legacyStored: [Int] = []
    var postQuantumStored: [GetAddressUtxosReply] = []
}

/// A wallet with one account and one legacy receiver, and a server, as one test sees them.
private final class Fixture: Sendable {
    let account = AccountUUID(id: [UInt8](repeating: 0x11, count: 16))
    let legacyAddress = "tmLegacyReceiverOfTheAccount"
    /// The legacy coin the server returns, a new value each time, as the mock is a class.
    var legacyCoin: UnspentTransactionOutputEntityMock {
        UnspentTransactionOutputEntityMock(
            address: legacyAddress,
            txid: Data(repeating: 0x22, count: 32),
            index: 3,
            script: Data([0x76, 0xa9]),
            valueZat: 50_000,
            height: 4_726_100
        )
    }
    /// The queries the wallet plans, one per call, the last one again once they run out.
    private let plans: [GetAddressUtxosArg?]
    private let state = OSAllocatedUnfairLock(initialState: Seen())

    init(plans: [GetAddressUtxosArg?]) {
        self.plans = plans
    }

    var seen: Seen {
        state.withLock { $0 }
    }

    func nextPlan() -> GetAddressUtxosArg? {
        state.withLock { seen in
            let plan = plans.isEmpty ? nil : plans[min(seen.plans, plans.count - 1)]
            seen.plans += 1
            return plan
        }
    }

    func record(_ update: (inout Seen) -> Void) {
        state.withLock { update(&$0) }
    }
}

/// A line the fetch logged.
private struct LogLine: Sendable {
    let level: RecordingLogger.Level
    let message: String
}

/// A logger that keeps every line, for a test to read. The fetch logs from whatever task runs it.
private final class RecordingLogger: ZODLSwiftWalletSDK.Logger, Sendable {
    enum Level: Sendable {
        case debug
        case info
        case event
        case warn
        case error
        case sync
    }

    private let lines: OSAllocatedUnfairLock<[LogLine]> = OSAllocatedUnfairLock(initialState: [])

    /// Every message, at every level.
    var messages: [String] {
        lines.withLock { $0.map { $0.message } }
    }

    func messages(at level: Level) -> [String] {
        lines.withLock { $0.filter { $0.level == level }.map { $0.message } }
    }

    func maxLogLevel() -> OSLogger.LogLevel? {
        OSLogger.LogLevel.debug
    }

    func debug(_ message: String, file: StaticString, function: StaticString, line: Int) {
        record(Level.debug, message)
    }

    func info(_ message: String, file: StaticString, function: StaticString, line: Int) {
        record(Level.info, message)
    }

    func event(_ message: String, file: StaticString, function: StaticString, line: Int) {
        record(Level.event, message)
    }

    func warn(_ message: String, file: StaticString, function: StaticString, line: Int) {
        record(Level.warn, message)
    }

    func error(_ message: String, file: StaticString, function: StaticString, line: Int) {
        record(Level.error, message)
    }

    func sync(_ message: String, file: StaticString, function: StaticString, line: Int) {
        record(Level.sync, message)
    }

    private func record(_ level: Level, _ message: String) {
        lines.withLock { $0.append(LogLine(level: level, message: message)) }
    }
}

final class UTXOFetcherPostQuantumTests: XCTestCase {
    private let first = "utest1firstlookupaddress"
    private let second = "utest1secondlookupaddress"

    private static func query(_ addresses: [String], start: UInt64 = nu8) -> GetAddressUtxosArg {
        var query = GetAddressUtxosArg()
        query.addresses = addresses
        query.startHeight = start
        return query
    }

    /// A post-quantum coin paying the receiver whose lookup address is `address`.
    private static func reply(to address: String, index: Int32 = 0) -> GetAddressUtxosReply {
        var reply = GetAddressUtxosReply()
        reply.address = address
        reply.txid = Data(repeating: 0x33, count: 32)
        reply.index = index
        reply.valueZat = 70_000
        reply.height = nu8 + 100
        var data = PqOutputData()
        data.format = 0
        data.scheme = 1
        data.commitment = Data(repeating: 0x44, count: 32)
        reply.pq = data
        return reply
    }

    private static func account(_ id: AccountUUID) -> Account {
        Account(id: id, name: nil, keySource: nil, seedFingerprint: nil, hdAccountIndex: nil, ufvk: nil, uivk: nil)
    }

    private func makeFetcher(
        rustBackend: ZcashRustBackendWeldingMock,
        downloader: BlockDownloaderServiceMock,
        torEnabled: Bool = false,
        logger: ZODLSwiftWalletSDK.Logger = OSLogger(logLevel: .debug)
    ) -> UTXOFetcherImpl {
        UTXOFetcherImpl(
            blockDownloaderService: downloader,
            config: UTXOFetcherConfig(walletBirthdayProvider: { BlockHeight(0) }),
            rustBackend: rustBackend,
            metrics: SDKMetricsImpl(),
            logger: logger,
            sdkFlags: SDKFlags(torEnabled: torEnabled, exchangeRateEnabled: false)
        )
    }

    /// Runs the fetch in a task of its own, which a mock can cancel without cancelling the test, and returns the legacy
    /// coins it reported.
    private func fetchInItsOwnTask(_ fetcher: UTXOFetcherImpl) async throws -> LegacyOutcome {
        try await Task {
            let result = try await fetcher.fetch { _ in }
            return LegacyOutcome(inserted: result.inserted.map { $0.index }, skipped: result.skipped.map { $0.index })
        }.value
    }

    /// The wallet of `fixture`, which stores every post-quantum reply unless `storage` says otherwise.
    private func rustBackend(
        for fixture: Fixture,
        storage: @escaping @Sendable (GetAddressUtxosReply) throws -> PostQuantumUTXOStorage = { _ in PostQuantumUTXOStorage.stored }
    ) -> ZcashRustBackendWeldingMock {
        let rustBackend = ZcashRustBackendWeldingMock()
        rustBackend.listAccountsReturnValue = [Self.account(fixture.account)]
        rustBackend.listTransparentReceiversAccountUUIDReturnValue = [TransparentAddress(validatedEncoding: fixture.legacyAddress)]
        rustBackend.putUnspentTransparentOutputTxidIndexScriptValueHeightClosure = { _, index, _, _, _ in
            fixture.record { $0.legacyStored.append(index) }
        }
        rustBackend.postQuantumUTXOQueryAccountUUIDClosure = { _ in fixture.nextPlan() }
        rustBackend.putPostQuantumUnspentTransparentOutputAccountUUIDQueryReplyClosure = { _, _, reply in
            let result = try storage(reply)
            if result == PostQuantumUTXOStorage.stored {
                fixture.record { $0.postQuantumStored.append(reply) }
            }
            return result
        }
        return rustBackend
    }

    /// A server that does or does not support post-quantum coins, which answers the legacy query with the fixture's legacy
    /// coin and each post-quantum query with `replies`.
    private func downloader(
        for fixture: Fixture,
        supported: Bool,
        replies: @escaping @Sendable (GetAddressUtxosArg) throws -> [GetAddressUtxosReply] = { _ in [] }
    ) -> BlockDownloaderServiceMock {
        let downloader = BlockDownloaderServiceMock()
        downloader.fetchUnspentTransactionOutputsTAddressesStartHeightModeClosure = { addresses, startHeight, mode in
            fixture.record { $0.legacyRequests.append(LegacyRequest(addresses: addresses, startHeight: startHeight, mode: mode)) }
            let coin = fixture.legacyCoin
            return AsyncThrowingStream { continuation in
                continuation.yield(coin)
                continuation.finish()
            }
        }
        downloader.getInfoModeClosure = { mode in
            fixture.record { $0.infoModes.append(mode) }
            let info = LightWalletdInfoMock()
            info.underlyingPqTransparentSupport = supported
            return info
        }
        downloader.fetchUnspentTransactionOutputRepliesModeClosure = { request, mode in
            fixture.record { $0.postQuantumRequests.append((request: request, mode: mode)) }
            return AsyncThrowingStream { continuation in
                do {
                    for reply in try replies(request) {
                        continuation.yield(reply)
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
        }
        return downloader
    }

    /// The legacy refresh asked the server once, about the legacy receiver from height 0, and stored its coin.
    private func assertLegacyRequests(
        of fixture: Fixture,
        mode: ServiceMode = ServiceMode.direct,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        let seen = fixture.seen
        XCTAssertEqual(seen.legacyRequests.count, 1, file: file, line: line)
        XCTAssertEqual(seen.legacyRequests.first?.addresses, [fixture.legacyAddress], file: file, line: line)
        XCTAssertEqual(seen.legacyRequests.first?.startHeight, BlockHeight(0), file: file, line: line)
        XCTAssertEqual(seen.legacyRequests.first?.mode, mode, file: file, line: line)
        XCTAssertEqual(seen.legacyStored, [fixture.legacyCoin.index], file: file, line: line)
    }

    private func assertLegacyRefresh(
        of fixture: Fixture,
        returned result: (inserted: [UnspentTransactionOutputEntity], skipped: [UnspentTransactionOutputEntity]),
        mode: ServiceMode = ServiceMode.direct,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        assertLegacyRequests(of: fixture, mode: mode, file: file, line: line)
        XCTAssertEqual(result.inserted as? [UnspentTransactionOutputEntityMock], [fixture.legacyCoin], file: file, line: line)
        XCTAssertTrue(result.skipped.isEmpty, file: file, line: line)
    }

    /// A server that does not support post-quantum coins is asked only for legacy ones.
    func testUnsupportedServerIsAskedOnlyForLegacyCoins() async throws {
        let fixture = Fixture(plans: [Self.query([first])])
        let rustBackend = rustBackend(for: fixture)
        let downloader = downloader(for: fixture, supported: false)

        let result = try await makeFetcher(rustBackend: rustBackend, downloader: downloader).fetch { _ in }

        assertLegacyRefresh(of: fixture, returned: result)
        XCTAssertEqual(fixture.seen.infoModes, [ServiceMode.direct])
        XCTAssertTrue(fixture.seen.postQuantumRequests.isEmpty)
        XCTAssertFalse(rustBackend.putPostQuantumUnspentTransparentOutputAccountUUIDQueryReplyCalled)
    }

    /// A server that supports post-quantum coins is asked for the coins of the planned receivers, from the planned start,
    /// and each reply is stored for the account with the query as sent. The stored coins stay out of the legacy result.
    func testSupportedServerIsAskedTheQueryTheWalletPlans() async throws {
        let fixture = Fixture(plans: [Self.query([first, second])])
        let rustBackend = rustBackend(for: fixture)
        let downloader = downloader(for: fixture, supported: true) { _ in
            [Self.reply(to: "utest1firstlookupaddress")]
        }

        let result = try await makeFetcher(rustBackend: rustBackend, downloader: downloader).fetch { _ in }

        assertLegacyRefresh(of: fixture, returned: result)
        let seen = fixture.seen
        XCTAssertEqual(seen.infoModes.count, 1)
        XCTAssertEqual(seen.postQuantumRequests.map { $0.request }, [Self.query([first, second])])
        XCTAssertEqual(seen.postQuantumRequests.first?.mode, ServiceMode.direct)
        XCTAssertEqual(seen.postQuantumStored, [Self.reply(to: first)])
        let stored = rustBackend.putPostQuantumUnspentTransparentOutputAccountUUIDQueryReplyReceivedArguments
        XCTAssertEqual(stored?.accountUUID, fixture.account)
        XCTAssertEqual(stored?.query, Self.query([first, second]))
    }

    /// With Tor on, the post-quantum query takes the legacy refresh's mode, its own circuit.
    func testPostQuantumQueryTakesTheLegacyRefreshMode() async throws {
        let fixture = Fixture(plans: [Self.query([first])])
        let rustBackend = rustBackend(for: fixture)
        let downloader = downloader(for: fixture, supported: true)

        let result = try await makeFetcher(rustBackend: rustBackend, downloader: downloader, torEnabled: true).fetch { _ in }

        assertLegacyRefresh(of: fixture, returned: result, mode: ServiceMode.uniqueTor)
        XCTAssertEqual(fixture.seen.postQuantumRequests.map { $0.mode }, [ServiceMode.uniqueTor])
        XCTAssertEqual(fixture.seen.infoModes, [ServiceMode.defaultTor])
    }

    /// When the wallet plans no query, as where NU8 does not activate or no post-quantum receiver is watched, the server
    /// is asked neither about its support nor for post-quantum coins.
    func testNoPlannedQueryAsksNothing() async throws {
        let fixture = Fixture(plans: [nil])
        let rustBackend = rustBackend(for: fixture)
        let downloader = downloader(for: fixture, supported: true)

        let result = try await makeFetcher(rustBackend: rustBackend, downloader: downloader).fetch { _ in }

        assertLegacyRefresh(of: fixture, returned: result)
        XCTAssertTrue(fixture.seen.infoModes.isEmpty)
        XCTAssertTrue(fixture.seen.postQuantumRequests.isEmpty)
    }

    /// A stored coin that makes the wallet watch one more receiver is followed by exactly one more query, for the new
    /// receiver only, from the same start, and the refresh then ends.
    func testReceiverWatchedAfterAStoredCoinIsAskedAboutOnceMore() async throws {
        let fixture = Fixture(plans: [Self.query([first]), Self.query([first, second])])
        let rustBackend = rustBackend(for: fixture)
        let downloader = downloader(for: fixture, supported: true) { request in
            request.addresses.map { Self.reply(to: $0) }
        }

        let result = try await makeFetcher(rustBackend: rustBackend, downloader: downloader).fetch { _ in }

        assertLegacyRefresh(of: fixture, returned: result)
        let seen = fixture.seen
        XCTAssertEqual(seen.postQuantumRequests.map { $0.request }, [Self.query([first]), Self.query([second])])
        XCTAssertEqual(seen.postQuantumStored, [Self.reply(to: first), Self.reply(to: second)])
        XCTAssertEqual(seen.plans, 3, "the plan is read once more after the last query, which finds nothing new")
        XCTAssertEqual(seen.infoModes.count, 1, "the server is asked about its support once per pass")
    }

    /// A server error during the post-quantum query is logged, the legacy result stands, and the fetch does not throw.
    func testPostQuantumServerErrorLeavesTheLegacyResult() async throws {
        let fixture = Fixture(plans: [Self.query([first])])
        let rustBackend = rustBackend(for: fixture)
        let downloader = downloader(for: fixture, supported: true) { _ in
            throw ZcashError.serviceFetchUTXOsFailed(LightWalletServiceError.timeOut)
        }

        let result = try await makeFetcher(rustBackend: rustBackend, downloader: downloader).fetch { _ in }

        assertLegacyRefresh(of: fixture, returned: result)
        XCTAssertEqual(fixture.seen.postQuantumRequests.count, 1)
        XCTAssertTrue(fixture.seen.postQuantumStored.isEmpty)
    }

    /// A server that cannot be asked about its support is not asked for post-quantum coins, and the legacy result stands.
    func testUnavailableServerInfoLeavesTheLegacyResult() async throws {
        let fixture = Fixture(plans: [Self.query([first])])
        let rustBackend = rustBackend(for: fixture)
        let downloader = downloader(for: fixture, supported: true)
        downloader.getInfoModeClosure = nil
        downloader.getInfoModeThrowableError = ZcashError.serviceGetInfoFailed(LightWalletServiceError.timeOut)

        let result = try await makeFetcher(rustBackend: rustBackend, downloader: downloader).fetch { _ in }

        assertLegacyRefresh(of: fixture, returned: result)
        XCTAssertTrue(fixture.seen.postQuantumRequests.isEmpty)
    }

    /// A misbehaving reply stops the account's post-quantum refresh for this pass: the rest of the reply is not stored,
    /// and no further query is sent, even for a receiver the wallet watches by then.
    func testMisbehavingReplyStopsTheAccountsRefresh() async throws {
        let fixture = Fixture(plans: [Self.query([first]), Self.query([first, second])])
        let rustBackend = rustBackend(for: fixture) { reply in
            reply.index == 0 ? PostQuantumUTXOStorage.rejected(PostQuantumUTXORejection.addressMismatch) : PostQuantumUTXOStorage.stored
        }
        let downloader = downloader(for: fixture, supported: true) { _ in
            [Self.reply(to: "utest1firstlookupaddress", index: 0), Self.reply(to: "utest1firstlookupaddress", index: 1)]
        }

        let result = try await makeFetcher(rustBackend: rustBackend, downloader: downloader).fetch { _ in }

        assertLegacyRefresh(of: fixture, returned: result)
        let seen = fixture.seen
        XCTAssertEqual(seen.postQuantumRequests.map { $0.request }, [Self.query([first])])
        XCTAssertEqual(rustBackend.putPostQuantumUnspentTransparentOutputAccountUUIDQueryReplyCallsCount, 1)
        XCTAssertTrue(seen.postQuantumStored.isEmpty)
        XCTAssertEqual(seen.plans, 1, "the plan is not read again after a misbehaving reply")
    }

    /// A failure to plan or store is logged, the legacy result stands, and the fetch does not throw.
    func testWalletFailureLeavesTheLegacyResult() async throws {
        let fixture = Fixture(plans: [Self.query([first])])
        let rustBackend = rustBackend(for: fixture) { _ in
            throw PostQuantumUTXOError.storeFailed("an unclassified error occurred")
        }
        let downloader = downloader(for: fixture, supported: true) { _ in
            [Self.reply(to: "utest1firstlookupaddress")]
        }

        let result = try await makeFetcher(rustBackend: rustBackend, downloader: downloader).fetch { _ in }

        assertLegacyRefresh(of: fixture, returned: result)
        XCTAssertEqual(fixture.seen.postQuantumRequests.count, 1)

        let unplannable = Fixture(plans: [])
        let failingBackend = self.rustBackend(for: unplannable)
        failingBackend.postQuantumUTXOQueryAccountUUIDClosure = nil
        failingBackend.postQuantumUTXOQueryAccountUUIDThrowableError = PostQuantumUTXOError.queryFailed("an unclassified error occurred")
        let unplannableDownloader = self.downloader(for: unplannable, supported: true)

        let unplannableResult = try await makeFetcher(rustBackend: failingBackend, downloader: unplannableDownloader).fetch { _ in }

        assertLegacyRefresh(of: unplannable, returned: unplannableResult)
        XCTAssertTrue(unplannable.seen.infoModes.isEmpty)
        XCTAssertTrue(unplannable.seen.postQuantumRequests.isEmpty)
    }

    /// A misbehaving reply stops only its own account's refresh: the next account is still asked about, and its coins
    /// are stored for it.
    func testMisbehavingReplyLeavesTheNextAccountsRefresh() async throws {
        let other = AccountUUID(id: [UInt8](repeating: 0x12, count: 16))
        let fixture = Fixture(plans: [])
        let rustBackend = rustBackend(for: fixture) { reply in
            reply.address == "utest1firstlookupaddress"
                ? PostQuantumUTXOStorage.rejected(PostQuantumUTXORejection.addressMismatch)
                : PostQuantumUTXOStorage.stored
        }
        rustBackend.listAccountsReturnValue = [Self.account(fixture.account), Self.account(other)]
        rustBackend.listTransparentReceiversAccountUUIDClosure = { account in
            account == fixture.account ? [TransparentAddress(validatedEncoding: fixture.legacyAddress)] : []
        }
        rustBackend.postQuantumUTXOQueryAccountUUIDClosure = { account in
            fixture.record { $0.plannedAccounts.append(account) }
            return account == fixture.account
                ? Self.query(["utest1firstlookupaddress"])
                : Self.query(["utest1secondlookupaddress"])
        }
        let downloader = downloader(for: fixture, supported: true) { request in
            request.addresses.map { Self.reply(to: $0) }
        }

        let result = try await makeFetcher(rustBackend: rustBackend, downloader: downloader).fetch { _ in }

        assertLegacyRefresh(of: fixture, returned: result)
        let seen = fixture.seen
        XCTAssertEqual(seen.postQuantumRequests.map { $0.request }, [Self.query([first]), Self.query([second])])
        XCTAssertEqual(seen.postQuantumStored, [Self.reply(to: second)])
        XCTAssertEqual(rustBackend.putPostQuantumUnspentTransparentOutputAccountUUIDQueryReplyReceivedArguments?.accountUUID, other)
        XCTAssertEqual(
            seen.plannedAccounts,
            [fixture.account, other, other],
            "the misbehaving account is not planned again; the next one is, after its round"
        )
        XCTAssertEqual(seen.infoModes.count, 1)
    }

    /// A server can make up a coin for every receiver it is asked about, and each stored coin makes the wallet watch more
    /// receivers, so an account's refresh stops after 32 rounds in a pass and logs that, naming no address. The rest is
    /// left to the next pass, and the legacy result stands.
    func testRefreshOfAnAccountStopsAfterThirtyTwoRounds() async throws {
        let receivers = (0..<40).map { "utest1receiver\($0)" }
        let fixture = Fixture(plans: receivers.indices.map { Self.query(Array(receivers[...$0])) })
        let rustBackend = rustBackend(for: fixture)
        let downloader = downloader(for: fixture, supported: true) { request in
            request.addresses.map { Self.reply(to: $0) }
        }
        let logger = RecordingLogger()

        let result = try await makeFetcher(rustBackend: rustBackend, downloader: downloader, logger: logger).fetch { _ in }

        assertLegacyRefresh(of: fixture, returned: result)
        let seen = fixture.seen
        XCTAssertEqual(seen.postQuantumRequests.map { $0.request.addresses }, receivers.prefix(32).map { [$0] })
        XCTAssertEqual(seen.postQuantumStored.count, 32)
        XCTAssertEqual(logger.messages(at: RecordingLogger.Level.info).filter { $0.contains("32 rounds") }.count, 1)
        XCTAssertFalse(logger.messages.contains { $0.contains("utest1") }, "no log line names an address")
    }

    /// A sync stopped while the wallet plans its queries asks the server neither about its support nor for post-quantum
    /// coins. The legacy result stands.
    func testStoppedSyncAsksTheServerNothingMore() async throws {
        let fixture = Fixture(plans: [Self.query([first])])
        let rustBackend = rustBackend(for: fixture)
        rustBackend.postQuantumUTXOQueryAccountUUIDClosure = { _ in
            withUnsafeCurrentTask { $0?.cancel() }
            return fixture.nextPlan()
        }
        let downloader = downloader(for: fixture, supported: true)

        let outcome = try await fetchInItsOwnTask(makeFetcher(rustBackend: rustBackend, downloader: downloader))

        assertLegacyRequests(of: fixture)
        XCTAssertEqual(outcome, LegacyOutcome(inserted: [fixture.legacyCoin.index], skipped: []))
        XCTAssertTrue(fixture.seen.infoModes.isEmpty)
        XCTAssertTrue(fixture.seen.postQuantumRequests.isEmpty)
    }

    /// A sync stopped during a round sends no further round, even for a receiver the wallet watches by then. The legacy
    /// result stands.
    func testStoppedSyncSendsNoFurtherRound() async throws {
        let fixture = Fixture(plans: [Self.query([first]), Self.query([first, second])])
        let rustBackend = rustBackend(for: fixture)
        let downloader = downloader(for: fixture, supported: true) { request in
            withUnsafeCurrentTask { $0?.cancel() }
            return request.addresses.map { Self.reply(to: $0) }
        }

        let outcome = try await fetchInItsOwnTask(makeFetcher(rustBackend: rustBackend, downloader: downloader))

        assertLegacyRequests(of: fixture)
        XCTAssertEqual(outcome, LegacyOutcome(inserted: [fixture.legacyCoin.index], skipped: []))
        XCTAssertEqual(fixture.seen.postQuantumRequests.map { $0.request }, [Self.query([first])])
    }
}
