//
//  BlockEnhancerPostQuantumHistoryTests.swift
//
//  Verifies how `BlockEnhancerImpl.enhance` answers the wallet's post-quantum history requests: only from a server
//  that supports it, and each request recorded as checked only after the server's
//  whole reply to it is stored.
//

import os
import XCTest
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

/// NU8's activation height on testnet.
private let nu8: UInt32 = 4_726_000

/// The widest range the wallet asks about at once, as it issues post-quantum history requests after NU8.
private let window: UInt32 = 121

/// How the server was asked for one reply, beside the range `Recorded.fetched` holds.
private struct Asked: Sendable, Equatable {
    let limits: PostQuantumHistoryLimits
    let networkType: NetworkType
    let mode: ServiceMode
}

/// What a wallet was asked to store and record. The generated mock closures are not isolated.
private struct Recorded: Sendable {
    /// The start of the next request for each receiver, by lookup address.
    var starts: [String: UInt32]
    /// The ranges the server was asked about, in order.
    var fetched: [BlockRange] = []
    /// How the server was asked for each reply, in the order of `fetched`.
    var asked: [Asked] = []
    /// How many transactions of each reply the direct Tor connection returned, in the order of `fetched`.
    var returnedOverTor: [Int] = []
    /// The replies stored, in order.
    var stored: [[PostQuantumHistoryTransaction]] = []
    /// The heights each receiver was recorded as checked through, in order.
    var notified: [String: [BlockHeight]] = [:]
}

/// The post-quantum history requests of a wallet, issued as the wallet issues them: one range at a time, and again for
/// the next range once a request is recorded as checked, until the range reaches the chain tip.
private final class PostQuantumHistoryWallet: Sendable {
    let tip: UInt32
    let requestAt: Date?
    /// Whether a request runs from its start through the chain tip, as librustzcash issues it since 0.26.0, instead of
    /// being limited to the widest range the wallet asks about at once.
    let throughTheTip: Bool
    private let state: OSAllocatedUnfairLock<Recorded>

    init(addresses: [String], tip: UInt32, requestAt: Date? = nil, throughTheTip: Bool = false, firstStart: UInt32 = nu8) {
        self.tip = tip
        self.requestAt = requestAt
        self.throughTheTip = throughTheTip
        var starts: [String: UInt32] = [:]
        for address in addresses {
            starts[address] = firstStart
        }
        state = OSAllocatedUnfairLock(initialState: Recorded(starts: starts))
    }

    var recorded: Recorded {
        state.withLock { $0 }
    }

    func request(address: String, start: UInt32) -> TransactionsInvolvingAddress {
        TransactionsInvolvingAddress(
            address: address,
            isPostQuantum: true,
            blockRangeStart: start,
            blockRangeEnd: (throughTheTip ? tip : min(tip, start + window - 1)) + 1,
            requestAt: requestAt,
            txStatusFilter: .mined,
            outputStatusFilter: .all
        )
    }

    func requests() -> [TransactionDataRequest] {
        state.withLock { recorded in
            recorded.starts
                .sorted { $0.key < $1.key }
                .filter { $0.value <= tip }
                .map { TransactionDataRequest.transactionsInvolvingAddress(request(address: $0.key, start: $0.value)) }
        }
    }

    func fetched(_ filter: TransparentAddressBlockFilter) {
        state.withLock { $0.fetched.append(filter.range) }
    }

    func fetched(_ filter: TransparentAddressBlockFilter, limits: PostQuantumHistoryLimits, networkType: NetworkType, mode: ServiceMode) {
        state.withLock { recorded in
            recorded.fetched.append(filter.range)
            recorded.asked.append(Asked(limits: limits, networkType: networkType, mode: mode))
        }
    }

    func returnedOverTor(_ count: Int) {
        state.withLock { $0.returnedOverTor.append(count) }
    }

    func store(_ transactions: [PostQuantumHistoryTransaction]) {
        state.withLock { $0.stored.append(transactions) }
    }

    func notify(_ request: TransactionsInvolvingAddress, asOf height: BlockHeight) {
        state.withLock { recorded in
            recorded.notified[request.address, default: []].append(height)
            // Like the wallet, accept the listed request or one narrowed to its first part, and nothing else.
            guard
                let listedStart = recorded.starts[request.address],
                request.isPostQuantum,
                request.blockRangeStart == listedStart,
                request.requestAt == requestAt,
                request.txStatusFilter == .mined,
                request.outputStatusFilter == .all,
                let end = request.blockRangeEnd,
                end > listedStart,
                end <= self.request(address: request.address, start: listedStart).blockRangeEnd ?? end,
                height == BlockHeight(end) - 1
            else {
                return
            }
            recorded.starts[request.address] = end
        }
    }
}

final class BlockEnhancerPostQuantumHistoryTests: XCTestCase {
    private let first = "utest1firstlookupaddress"
    private let second = "utest1secondlookupaddress"

    private func makeEnhancer(
        rustBackend: ZcashRustBackendWeldingMock,
        service: LightWalletServiceMock,
        torEnabled: Bool = false
    ) -> BlockEnhancerImpl {
        BlockEnhancerImpl(
            blockDownloaderService: BlockDownloaderServiceMock(),
            rustBackend: rustBackend,
            transactionRepository: transactionRepository(),
            metrics: SDKMetricsImpl(),
            service: service,
            logger: OSLogger(logLevel: .debug),
            sdkFlags: SDKFlags(torEnabled: torEnabled, exchangeRateEnabled: false),
            networkType: .testnet
        )
    }

    private func transactionRepository() -> TransactionRepositoryMock {
        let repository = TransactionRepositoryMock()
        repository.findInLimitKindReturnValue = []
        return repository
    }

    /// A Rust backend serving `wallet`'s requests.
    private func rustBackend(for wallet: PostQuantumHistoryWallet) -> ZcashRustBackendWeldingMock {
        let rustBackend = ZcashRustBackendWeldingMock()
        rustBackend.transactionDataRequestsClosure = { wallet.requests() }
        rustBackend.storePostQuantumHistoryClosure = { wallet.store($0) }
        rustBackend.notifyAddressCheckedAsOfClosure = { wallet.notify($0, asOf: $1) }
        return rustBackend
    }

    /// A server that does or does not support post-quantum history, and answers every request with `reply`.
    private func service(
        for wallet: PostQuantumHistoryWallet,
        supported: Bool,
        reply: @escaping @Sendable (AsyncThrowingStream<RawTransaction, Error>.Continuation) -> Void
    ) -> LightWalletServiceMock {
        service(for: wallet, supported: supported) { continuation, _ in
            reply(continuation)
        }
    }

    /// A server that does or does not support post-quantum history, and answers each request with `reply`, which also
    /// receives the range the request asks about.
    private func service(
        for wallet: PostQuantumHistoryWallet,
        supported: Bool,
        reply: @escaping @Sendable (AsyncThrowingStream<RawTransaction, Error>.Continuation, BlockRange) -> Void
    ) -> LightWalletServiceMock {
        let service = LightWalletServiceMock()
        let info = LightWalletdInfoMock()
        info.underlyingPqTransparentSupport = supported
        service.getInfoModeReturnValue = info
        service.getPostQuantumHistoryLimitsNetworkTypeModeClosure = { filter, limits, networkType, mode in
            wallet.fetched(filter, limits: limits, networkType: networkType, mode: mode)
            return AsyncThrowingStream { continuation in
                reply(continuation, filter.range)
            }
        }
        return service
    }

    /// A server reached over the direct Tor connection, whose info is the one `TorLwdConn` decodes from `infoBytes`, the
    /// bytes `zcashlc_tor_lwd_conn_get_info` returns, and which answers each request with what the Tor call returns for
    /// `serverReply`: the reply read no further than its first transaction past one of the limits it is given, which is
    /// kept, as `zcashlc_tor_lwd_conn_fetch_pq_history` reads it.
    private func torService(
        for wallet: PostQuantumHistoryWallet,
        infoBytes: Data,
        serverReply: @escaping @Sendable (BlockRange) -> [RawTransaction]
    ) throws -> LightWalletServiceMock {
        let service = LightWalletServiceMock()
        service.getInfoModeReturnValue = try TorLwdConn.lightdInfo(from: infoBytes)
        service.getPostQuantumHistoryLimitsNetworkTypeModeClosure = { filter, limits, networkType, mode in
            wallet.fetched(filter, limits: limits, networkType: networkType, mode: mode)
            let returned = Self.readAsTheTorCallReads(serverReply(filter.range), within: limits)
            wallet.returnedOverTor(returned.count)
            var remaining = returned.makeIterator()
            return AsyncThrowingStream { remaining.next() }
        }
        return service
    }

    /// The transactions of `reply` the Tor call returns: all of them, or those through the first that passes one of
    /// `limits`, in the order the Rust layer checks them.
    private static func readAsTheTorCallReads(_ reply: [RawTransaction], within limits: PostQuantumHistoryLimits) -> [RawTransaction] {
        var returned: [RawTransaction] = []
        var charged = 0
        for transaction in reply {
            returned.append(transaction)
            charged += max(transaction.data.count, limits.minTransactionBytes)
            let pastCount = limits.maxTransactions.map { returned.count > $0 } ?? false
            if pastCount || transaction.data.count > limits.maxTransactionBytes || charged > limits.byteBudget {
                break
            }
        }
        return returned
    }

    /// The info of a v0.7.0 server that supports post-quantum history, encoded as `zcashlc_tor_lwd_conn_get_info` returns
    /// it: field 19, `pq_transparent_support`, set to true, and nothing else. `lightd_info_tests.rs` checks that the Rust
    /// layer encodes the flag so.
    private static let torInfoWithSupport = Data([0x98, 0x01, 0x01])

    /// The info of a server that does not support post-quantum history, as `zcashlc_tor_lwd_conn_get_info` returns it:
    /// field 19 is false, so it is not encoded.
    private static let torInfoWithoutSupport = Data()

    /// The limits the sync reads a reply over `blocks` blocks within.
    private static func limits(blocks: UInt32) -> PostQuantumHistoryLimits {
        PostQuantumHistoryLimits(
            maxTransactions: blocks > 1 ? 12_100 : nil,
            byteBudget: Int(blocks) * 2_000_000,
            maxTransactionBytes: 2_000_000,
            minTransactionBytes: 20
        )
    }

    private static func minedTransaction(at height: UInt64) -> RawTransaction {
        minedTransaction(at: height, data: Data([0x07, 0x00, 0x00, 0x80]))
    }

    /// A transaction mined at `height` whose encoding is `data`. The transactions of a long reply share one `data`, so the
    /// reply costs the test only the memory the enhancer keeps of it.
    private static func minedTransaction(at height: UInt64, data: Data) -> RawTransaction {
        var transaction = RawTransaction()
        transaction.data = data
        transaction.height = height
        return transaction
    }

    /// How many transactions as long as the largest block a reply holds within the byte budget.
    private static let longestTransactionsWithinTheBudget =
        BlockEnhancerImpl.postQuantumHistoryByteBudget(blocks: window) / BlockEnhancerImpl.maxTransactionBytes

    private static let oneMinedTransaction: @Sendable (AsyncThrowingStream<RawTransaction, Error>.Continuation) -> Void = { continuation in
        continuation.yield(BlockEnhancerPostQuantumHistoryTests.minedTransaction(at: UInt64(nu8 + 5)))
        continuation.finish()
    }

    /// With a server that supports it, each request's whole reply is stored, and the request is then recorded as checked
    /// through the last height of its range, as issued. The wallet's next request is answered in the next round, until the
    /// chain tip, and the server is asked whether it supports post-quantum history once.
    func testSupportedServerHistoryIsStoredAndRecordedThroughTheLastHeightOfEachRequest() async throws {
        let tip = nu8 + 300
        let wallet = PostQuantumHistoryWallet(addresses: [first, second], tip: tip)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true, reply: Self.oneMinedTransaction)

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        let recorded = wallet.recorded
        let expectedHeights = [BlockHeight(nu8 + 120), BlockHeight(nu8 + 241), BlockHeight(tip)]
        XCTAssertEqual(recorded.notified[first], expectedHeights)
        XCTAssertEqual(recorded.notified[second], expectedHeights)
        XCTAssertEqual(recorded.stored.count, 6)
        for reply in recorded.stored {
            XCTAssertEqual(
                reply,
                [PostQuantumHistoryTransaction(rawTransaction: [0x07, 0x00, 0x00, 0x80], minedHeight: nu8 + 5)]
            )
        }
        XCTAssertEqual(recorded.fetched.first?.start.height, UInt64(nu8))
        XCTAssertEqual(recorded.fetched.first?.end.height, UInt64(nu8 + 120))
        XCTAssertEqual(service.getInfoModeCallsCount, 1)
        XCTAssertFalse(rustBackend.decryptAndStoreTransactionTxBytesMinedHeightCalled)
    }

    /// A server that does not support post-quantum history is not asked for it, and nothing is recorded.
    func testUnsupportedServerIsNotAskedAndNothingIsRecorded() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first, second], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: false, reply: Self.oneMinedTransaction)

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertEqual(service.getInfoModeCallsCount, 1)
        XCTAssertFalse(service.getPostQuantumHistoryLimitsNetworkTypeModeCalled)
        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// Over Tor, a server that supports post-quantum history says so in the info the direct Tor connection decodes, and is
    /// asked for it through that connection: the first 121-block window of the request, on a circuit of its own, within the
    /// limits the sync reads a reply within, naming the wallet's network. The reply is stored, and the request is recorded
    /// as checked through the window's last height.
    func testOverTorASupportingServerAnswersPostQuantumHistory() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let service = try torService(for: wallet, infoBytes: Self.torInfoWithSupport) { _ in
            [Self.minedTransaction(at: UInt64(nu8 + 5))]
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service, torEnabled: true).enhance(at: 0...1) { _ in }

        let recorded = wallet.recorded
        XCTAssertEqual(service.getInfoModeReceivedMode, ServiceMode.defaultTor)
        XCTAssertFalse(service.getTaddressTransactionsModeCalled)
        XCTAssertEqual(recorded.fetched.first?.start.height, UInt64(nu8))
        XCTAssertEqual(recorded.fetched.first?.end.height, UInt64(nu8 + 120))
        XCTAssertEqual(
            recorded.asked.first,
            Asked(limits: Self.limits(blocks: window), networkType: .testnet, mode: .uniqueTor)
        )
        XCTAssertEqual(recorded.asked.map(\.mode), Array(repeating: ServiceMode.uniqueTor, count: recorded.fetched.count))
        XCTAssertEqual(
            recorded.stored.first,
            [PostQuantumHistoryTransaction(rawTransaction: [0x07, 0x00, 0x00, 0x80], minedHeight: nu8 + 5)]
        )
        XCTAssertEqual(recorded.notified[first]?.first, BlockHeight(nu8 + 120))
        XCTAssertEqual(recorded.notified[first], [BlockHeight(nu8 + 120), BlockHeight(nu8 + 241), BlockHeight(nu8 + 300)])
    }

    /// Over Tor, a server whose info says it does not support post-quantum history is not asked for it, and nothing is
    /// recorded.
    func testOverTorAServerWithoutSupportIsNotAsked() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let service = try torService(for: wallet, infoBytes: Self.torInfoWithoutSupport) { _ in
            [Self.minedTransaction(at: UInt64(nu8 + 5))]
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service, torEnabled: true).enhance(at: 0...1) { _ in }

        XCTAssertEqual(service.getInfoModeReceivedMode, ServiceMode.defaultTor)
        XCTAssertFalse(service.getPostQuantumHistoryLimitsNetworkTypeModeCalled)
        XCTAssertFalse(service.getTaddressTransactionsModeCalled)
        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// Over Tor, a window whose reply passes the count limit is read no further than its 12,101st transaction, and is asked
    /// again in halves as over gRPC: each piece that fits is stored and recorded through its own last height, and each ask
    /// names the limits of its own range.
    func testOverTorABusyWindowIsAskedAgainInHalves() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 120)
        let rustBackend = rustBackend(for: wallet)
        let busy = 20_000
        let service = try torService(for: wallet, infoBytes: Self.torInfoWithSupport) { range in
            let count = range.start.height == UInt64(nu8) && range.end.height - range.start.height + 1 > 60 ? busy : 1
            return Array(repeating: Self.minedTransaction(at: UInt64(nu8 + 5)), count: count)
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service, torEnabled: true).enhance(at: 0...1) { _ in }

        let recorded = wallet.recorded
        XCTAssertEqual(recorded.fetched.map { $0.start.height }, [UInt64(nu8), UInt64(nu8), UInt64(nu8 + 60)])
        XCTAssertEqual(recorded.fetched.map { $0.end.height }, [UInt64(nu8 + 120), UInt64(nu8 + 59), UInt64(nu8 + 120)])
        XCTAssertEqual(recorded.asked.map(\.limits), [Self.limits(blocks: 121), Self.limits(blocks: 60), Self.limits(blocks: 61)])
        XCTAssertEqual(recorded.asked.map(\.mode), [.uniqueTor, .uniqueTor, .uniqueTor])
        // The busy window's reply ends at the transaction that passes the count limit, which the sync reads and stops at.
        XCTAssertEqual(recorded.returnedOverTor, [BlockEnhancerImpl.maxPostQuantumHistoryTransactions + 1, 1, 1])
        XCTAssertEqual(recorded.notified[first], [BlockHeight(nu8 + 59), BlockHeight(nu8 + 120)])
        XCTAssertEqual(recorded.stored.map(\.count), [1, 1])
    }

    /// Over Tor, a window busy in every piece is read one block at a time, as over gRPC. A request over one block is asked
    /// with no count limit, and its reply is stored whatever its count.
    func testOverTorAWindowBusyInEveryPieceIsReadOneBlockAtATime() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 3)
        let rustBackend = rustBackend(for: wallet)
        let busy = BlockEnhancerImpl.maxPostQuantumHistoryTransactions + 1
        let service = try torService(for: wallet, infoBytes: Self.torInfoWithSupport) { _ in
            Array(repeating: Self.minedTransaction(at: UInt64(nu8 + 1)), count: busy + 5)
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service, torEnabled: true).enhance(at: 0...1) { _ in }

        let recorded = wallet.recorded
        XCTAssertEqual(recorded.notified[first], [BlockHeight(nu8), BlockHeight(nu8 + 1), BlockHeight(nu8 + 2), BlockHeight(nu8 + 3)])
        XCTAssertEqual(recorded.stored.map(\.count), [busy + 5, busy + 5, busy + 5, busy + 5])
        XCTAssertEqual(recorded.fetched.count, 8)
        let oneBlockAsks = recorded.asked.filter { $0.limits.maxTransactions == nil }
        XCTAssertEqual(oneBlockAsks.count, 4)
        XCTAssertEqual(oneBlockAsks.map(\.limits), Array(repeating: Self.limits(blocks: 1), count: 4))
    }

    /// Over Tor, a reply whose transactions together pass the byte budget is read no further than the transaction that
    /// passes it, and fails the request as over gRPC: nothing of it is stored, nothing is recorded, and the request is not
    /// asked again in the pass.
    func testOverTorAReplyOverTheByteBudgetIsNeitherStoredNorRecorded() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let longest = Data(count: BlockEnhancerImpl.maxTransactionBytes)
        let service = try torService(for: wallet, infoBytes: Self.torInfoWithSupport) { _ in
            Array(repeating: Self.minedTransaction(at: UInt64(nu8 + 5), data: longest), count: Self.longestTransactionsWithinTheBudget)
                + Array(repeating: Self.minedTransaction(at: UInt64(nu8 + 6)), count: 50)
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service, torEnabled: true).enhance(at: 0...1) { _ in }

        // The 121 longest transactions fill the budget; the next one passes it and is the last the Tor call returns.
        XCTAssertEqual(wallet.recorded.returnedOverTor, [Self.longestTransactionsWithinTheBudget + 1])
        XCTAssertEqual(wallet.recorded.fetched.count, 1)
        XCTAssertEqual(wallet.recorded.asked.first?.limits, Self.limits(blocks: window))
        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// Over Tor, a transaction longer than the largest block is the last the Tor call returns, and fails the request as over
    /// gRPC: nothing of the reply is stored, and nothing is recorded.
    func testOverTorATransactionLongerThanABlockFailsTheRequest() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let oversized = Data(count: BlockEnhancerImpl.maxTransactionBytes + 1)
        let service = try torService(for: wallet, infoBytes: Self.torInfoWithSupport) { _ in
            [Self.minedTransaction(at: UInt64(nu8 + 5)), Self.minedTransaction(at: UInt64(nu8 + 6), data: oversized)]
                + Array(repeating: Self.minedTransaction(at: UInt64(nu8 + 7)), count: 50)
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service, torEnabled: true).enhance(at: 0...1) { _ in }

        XCTAssertEqual(wallet.recorded.returnedOverTor, [2])
        XCTAssertEqual(wallet.recorded.fetched.count, 1)
        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// When the server's info cannot be read, the server is treated as not supporting post-quantum history.
    func testUnreadableServerInfoIsTreatedAsUnsupported() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true, reply: Self.oneMinedTransaction)
        service.getInfoModeThrowableError = ZcashError.serviceGetInfoFailed(LightWalletServiceError.timeOut)

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertFalse(service.getPostQuantumHistoryLimitsNetworkTypeModeCalled)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// A reply that fails partway is neither stored nor recorded, and the request is not asked again in the same pass.
    func testFailedReplyIsNotRecorded() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true) { continuation in
            continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 5)))
            continuation.finish(throwing: ZcashError.serviceGetTaddressTxidsFailed(LightWalletServiceError.timeOut))
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertEqual(service.getPostQuantumHistoryLimitsNetworkTypeModeCallsCount, 1)
        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// A request whose reply fails is not asked again in the same pass, while the others go on.
    func testFailingRequestIsNotAskedAgainInThePass() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first, second], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true, reply: Self.oneMinedTransaction)
        let failing = first
        let asked = OSAllocatedUnfairLock<[String]>(initialState: [])
        service.getPostQuantumHistoryLimitsNetworkTypeModeClosure = { filter, _, _, _ in
            asked.withLock { $0.append(filter.address) }
            return AsyncThrowingStream { continuation in
                if filter.address == failing {
                    continuation.finish(throwing: ZcashError.serviceGetTaddressTxidsFailed(LightWalletServiceError.timeOut))
                } else {
                    Self.oneMinedTransaction(continuation)
                }
            }
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertEqual(asked.withLock { $0.filter { $0 == failing }.count }, 1)
        XCTAssertNil(wallet.recorded.notified[first])
        XCTAssertEqual(wallet.recorded.notified[second]?.count, 3)
    }

    /// Stopping the sync while a reply is still streaming stores nothing of it and records nothing, so the unread part of
    /// the window is asked again on the next pass.
    func testStoppingTheSyncWhileAReplyStreamsStoresAndRecordsNothing() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let replyOpened = expectation(description: "The reply is open and has delivered its transaction.")
        let open = OSAllocatedUnfairLock<AsyncThrowingStream<RawTransaction, Error>.Continuation?>(initialState: nil)
        let service = service(for: wallet, supported: true) { continuation in
            continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 5)))
            // The reply stays open until the test finishes it, as a reply a stop interrupts does.
            open.withLock { $0 = continuation }
            replyOpened.fulfill()
        }
        let enhancer = makeEnhancer(rustBackend: rustBackend, service: service)

        let task = Task { try await enhancer.enhance(at: 0...1) { _ in } }
        await fulfillment(of: [replyOpened], timeout: 5)
        task.cancel()

        do {
            _ = try await task.value
            XCTFail("a stopped sync must throw CancellationError")
        } catch is CancellationError {
            // Expected.
        }
        open.withLock { $0?.finish() }

        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// A reply that reports the sync stopped ends the pass. Its request is neither stored, recorded nor counted as failed,
    /// and no other receiver is asked.
    func testAStoppedReplyEndsThePassAndRecordsNothing() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first, second], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true) { continuation in
            continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 5)))
            continuation.finish(throwing: CancellationError())
        }

        do {
            _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }
            XCTFail("a stopped reply must end the pass with CancellationError")
        } catch is CancellationError {
            // Expected.
        }

        XCTAssertEqual(service.getPostQuantumHistoryLimitsNetworkTypeModeCallsCount, 1)
        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// A window whose reply passes the count limit is not stored: the server is asked again about its first half, and the
    /// rest of the window is asked as the wallet's next request. Each piece that fits is stored and recorded through its
    /// own last height.
    func testABusyWindowIsAskedAgainInHalvesAndThePieceThatFitsIsRecorded() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 120)
        let rustBackend = rustBackend(for: wallet)
        let busy = BlockEnhancerImpl.maxPostQuantumHistoryTransactions + 1
        let service = service(for: wallet, supported: true) { continuation, range in
            let count = range.start.height == UInt64(nu8) && range.end.height - range.start.height + 1 > 60 ? busy : 1
            for _ in 0 ..< count {
                continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 5)))
            }
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        let recorded = wallet.recorded
        XCTAssertEqual(recorded.fetched.map { $0.start.height }, [UInt64(nu8), UInt64(nu8), UInt64(nu8 + 60)])
        XCTAssertEqual(recorded.fetched.map { $0.end.height }, [UInt64(nu8 + 120), UInt64(nu8 + 59), UInt64(nu8 + 120)])
        XCTAssertEqual(recorded.notified[first], [BlockHeight(nu8 + 59), BlockHeight(nu8 + 120)])
        XCTAssertEqual(recorded.stored.map(\.count), [1, 1])
    }

    /// A request librustzcash issues over thousands of blocks is asked of the server over its first 121 blocks only, and is
    /// recorded as checked through the last height asked. The rest is the wallet's next request.
    func testARequestWiderThanTheWindowAsksOnlyItsFirst121Blocks() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 1_999, throughTheTip: true)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true, reply: Self.oneMinedTransaction)

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        let recorded = wallet.recorded
        XCTAssertEqual(recorded.fetched.first?.start.height, UInt64(nu8))
        XCTAssertEqual(recorded.fetched.first?.end.height, UInt64(nu8 + 120))
        XCTAssertEqual(recorded.notified[first]?.first, BlockHeight(nu8 + 120))
        for range in recorded.fetched {
            XCTAssertLessThanOrEqual(range.end.height - range.start.height + 1, UInt64(window))
        }
    }

    /// The next request starts after the height the last one was recorded through, and is asked over the next 121 blocks.
    func testTheNextRoundAsksTheNextWindow() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 1_999, throughTheTip: true)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true, reply: Self.oneMinedTransaction)

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        let recorded = wallet.recorded
        XCTAssertEqual(recorded.fetched.dropFirst().first?.start.height, UInt64(nu8 + 121))
        XCTAssertEqual(recorded.fetched.dropFirst().first?.end.height, UInt64(nu8 + 241))
        XCTAssertEqual(Array(recorded.notified[first]?.prefix(2) ?? []), [BlockHeight(nu8 + 120), BlockHeight(nu8 + 241)])
    }

    /// A reply over the count limit inside the first 121 blocks is asked again over the first half of that window, not of
    /// the whole request.
    func testHalvingStillWorksInsideTheWindow() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 1_999, throughTheTip: true)
        let rustBackend = rustBackend(for: wallet)
        let busy = BlockEnhancerImpl.maxPostQuantumHistoryTransactions + 1
        let service = service(for: wallet, supported: true) { continuation, range in
            let count = range.start.height == UInt64(nu8) && range.end.height - range.start.height + 1 > 60 ? busy : 1
            for _ in 0 ..< count {
                continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 5)))
            }
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        let recorded = wallet.recorded
        XCTAssertEqual(Array(recorded.fetched.prefix(3).map { $0.start.height }), [UInt64(nu8), UInt64(nu8), UInt64(nu8 + 60)])
        XCTAssertEqual(Array(recorded.fetched.prefix(3).map { $0.end.height }), [UInt64(nu8 + 120), UInt64(nu8 + 59), UInt64(nu8 + 180)])
        XCTAssertEqual(Array(recorded.notified[first]?.prefix(2) ?? []), [BlockHeight(nu8 + 59), BlockHeight(nu8 + 180)])
    }

    /// A request that starts within 121 blocks of the top of the height range is asked through its own end, without the
    /// window's end overflowing, and is recorded as checked through the last height asked.
    func testARequestNearTheTopOfTheHeightRangeIsAskedThroughItsEnd() async throws {
        let start = UInt32.max - 100
        let tip = UInt32.max - 1
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: tip, throughTheTip: true, firstStart: start)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true) { continuation in
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        let recorded = wallet.recorded
        XCTAssertEqual(recorded.fetched.map { $0.start.height }, [UInt64(start)])
        XCTAssertEqual(recorded.fetched.map { $0.end.height }, [UInt64(tip)])
        XCTAssertEqual(recorded.notified[first], [BlockHeight(tip)])
    }

    /// A window that is busy in every piece is read one block at a time, and a reply of one block is stored whatever its
    /// count.
    func testAWindowBusyInEveryPieceIsReadOneBlockAtATime() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 3)
        let rustBackend = rustBackend(for: wallet)
        let busy = BlockEnhancerImpl.maxPostQuantumHistoryTransactions + 1
        let service = service(for: wallet, supported: true) { continuation in
            for _ in 0 ..< busy {
                continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 1)))
            }
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        let recorded = wallet.recorded
        XCTAssertEqual(recorded.notified[first], [BlockHeight(nu8), BlockHeight(nu8 + 1), BlockHeight(nu8 + 2), BlockHeight(nu8 + 3)])
        XCTAssertEqual(recorded.stored.map(\.count), [busy, busy, busy, busy])
        XCTAssertEqual(recorded.fetched.count, 8)
    }

    /// A reply of one block that holds more bytes than a block can hold fails the request, however it is split: nothing of
    /// it is stored, and nothing is recorded.
    func testOneBlockReplyOverItsByteBudgetIsNeitherStoredNorRecorded() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true) { continuation in
            continuation.yield(Self.minedTransaction(at: UInt64(nu8), data: Data(count: 1_000_001)))
            continuation.yield(Self.minedTransaction(at: UInt64(nu8), data: Data(count: 1_000_000)))
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
        XCTAssertEqual(wallet.recorded.fetched.count, 1)
    }

    /// A reply of one block has no count limit, but every transaction costs at least `minTransactionBytes` of its budget, so
    /// a reply of empty transactions fails past 100,000 of them: nothing is stored, and nothing is recorded.
    func testOneBlockReplyOfTooManyEmptyTransactionsIsNeitherStoredNorRecorded() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true) { continuation in
            for _ in 0 ... 100_000 {
                continuation.yield(Self.minedTransaction(at: UInt64(nu8), data: Data()))
            }
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertEqual(BlockEnhancerImpl.minTransactionBytes, 20)
        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// A reply of one block of exactly 100,000 empty transactions is stored and recorded.
    func testOneBlockReplyOfTheMostEmptyTransactionsIsStoredAndRecorded() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true) { continuation in
            for _ in 0 ..< 100_000 {
                continuation.yield(Self.minedTransaction(at: UInt64(nu8), data: Data()))
            }
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertEqual(wallet.recorded.stored.map(\.count), [100_000])
        XCTAssertEqual(wallet.recorded.notified[first], [BlockHeight(nu8)])
    }

    /// Transactions the status filter drops are charged too, so a server cannot stream them without end.
    func testOneBlockReplyOfTooManyDroppedTransactionsIsNeitherStoredNorRecorded() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true) { continuation in
            for _ in 0 ... 100_000 {
                continuation.yield(Self.minedTransaction(at: 0, data: Data()))
            }
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// A reply of exactly the most transactions one request can hold is stored and recorded.
    func testReplyAtTheLimitIsStoredAndRecorded() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 100)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true) { continuation in
            for _ in 0 ..< BlockEnhancerImpl.maxPostQuantumHistoryTransactions {
                continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 5)))
            }
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertEqual(wallet.recorded.stored.map(\.count), [BlockEnhancerImpl.maxPostQuantumHistoryTransactions])
        XCTAssertEqual(wallet.recorded.notified[first], [BlockHeight(nu8 + 100)])
    }

    /// A transaction longer than the largest block fails the request before it is kept: nothing of the reply is stored,
    /// not even the transaction before it, and nothing is recorded.
    func testTransactionLongerThanABlockFailsTheRequest() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let oversized = Data(count: BlockEnhancerImpl.maxTransactionBytes + 1)
        let service = service(for: wallet, supported: true) { continuation in
            continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 5)))
            continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 6), data: oversized))
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertEqual(BlockEnhancerImpl.maxTransactionBytes, 2_000_000)
        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// Over OHTTP, a reply stops being read where it passes a bound: the failed request stops the gateway's reply, whose
    /// rest is never read, and nothing of it is stored or recorded.
    func testReplyOverOHTTPIsReadNoFurtherThanTheBound() async throws {
        OHTTPTestSupport.installExampleConfiguration()
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let oversized = Self.minedTransaction(at: UInt64(nu8 + 5), data: Data(count: BlockEnhancerImpl.maxTransactionBytes + 1))
        let rest = (0 ..< 500).map { _ in Self.minedTransaction(at: UInt64(nu8 + 6)) }
        let reply = PacedTaddressReply(transactions: [oversized] + rest, ending: .afterTheLastFrame)
        let ohttp = reply.service()
        let service = service(for: wallet, supported: true) { _ in }
        service.getPostQuantumHistoryLimitsNetworkTypeModeClosure = { filter, limits, networkType, mode in
            wallet.fetched(filter)
            return try ohttp.getPostQuantumHistory(filter, limits: limits, networkType: networkType, mode: mode)
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        await fulfillment(of: [reply.stopped], timeout: 5)
        XCTAssertLessThan(try XCTUnwrap(reply.sentWhenStopped), rest.count + 1)
        XCTAssertEqual(wallet.recorded.fetched.count, 1)
        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// A reply whose transactions together pass the byte budget fails the request, although each fits in a block and
    /// there are far fewer of them than the most one request can hold: nothing of it is stored, and nothing is recorded.
    func testReplyOverTheByteBudgetIsNeitherStoredNorRecorded() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 300)
        let rustBackend = rustBackend(for: wallet)
        let longest = Data(count: BlockEnhancerImpl.maxTransactionBytes)
        let service = service(for: wallet, supported: true) { continuation in
            for _ in 0 ..< Self.longestTransactionsWithinTheBudget {
                continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 5), data: longest))
            }
            continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 6)))
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertEqual(BlockEnhancerImpl.postQuantumHistoryByteBudget(blocks: window), 242_000_000)
        XCTAssertTrue(wallet.recorded.stored.isEmpty)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// A reply of exactly the byte budget of a 121-block window, in transactions as long as the largest block, is stored and
    /// recorded.
    func testReplyAtTheByteBudgetIsStoredAndRecorded() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 120)
        let rustBackend = rustBackend(for: wallet)
        let longest = Data(count: BlockEnhancerImpl.maxTransactionBytes)
        let service = service(for: wallet, supported: true) { continuation in
            for _ in 0 ..< Self.longestTransactionsWithinTheBudget {
                continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 5), data: longest))
            }
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertEqual(Self.longestTransactionsWithinTheBudget, 121)
        XCTAssertEqual(wallet.recorded.stored.map(\.count), [Self.longestTransactionsWithinTheBudget])
        XCTAssertEqual(wallet.recorded.notified[first], [BlockHeight(nu8 + 120)])
    }

    /// A request the wallet asks to be answered later is left for a later pass: the server is not asked, and nothing is
    /// recorded.
    func testRequestDueLaterIsDeferred() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 300, requestAt: Date().addingTimeInterval(3_600))
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true, reply: Self.oneMinedTransaction)

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertFalse(service.getInfoModeCalled)
        XCTAssertFalse(service.getPostQuantumHistoryLimitsNetworkTypeModeCalled)
        XCTAssertTrue(wallet.recorded.notified.isEmpty)
    }

    /// A request whose time has come is answered.
    func testRequestDueNowIsAnswered() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 100, requestAt: Date().addingTimeInterval(-60))
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true, reply: Self.oneMinedTransaction)

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertEqual(wallet.recorded.notified[first], [BlockHeight(nu8 + 100)])
    }

    /// One pass answers at most `maxPostQuantumHistoryRounds` rounds; the next pass picks up where it stopped.
    func testOnePassStopsAfterTheMostRounds() async throws {
        let rounds = UInt32(BlockEnhancerImpl.maxPostQuantumHistoryRounds)
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + window * (rounds + 10))
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true, reply: Self.oneMinedTransaction)

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertEqual(wallet.recorded.notified[first]?.count, BlockEnhancerImpl.maxPostQuantumHistoryRounds)
        XCTAssertEqual(wallet.recorded.notified[first]?.last, BlockHeight(nu8 + window * rounds - 1))
    }

    /// One pass answers 500 rounds of one address, as the Android SDK does, and the next pass resumes at the 501st.
    func testOnePassAnswersUpTo500PostQuantumHistoryRounds() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + window * 600)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true, reply: Self.oneMinedTransaction)
        let enhancer = makeEnhancer(rustBackend: rustBackend, service: service)

        _ = try await enhancer.enhance(at: 0...1) { _ in }

        XCTAssertEqual(wallet.recorded.notified[first]?.count, 500)
        XCTAssertEqual(wallet.recorded.notified[first]?.last, BlockHeight(nu8 + window * 500 - 1))

        _ = try await enhancer.enhance(at: 0...1) { _ in }

        // The 600 windows below the tip are followed by the window that holds the tip itself.
        XCTAssertEqual(wallet.recorded.notified[first]?.count, 601)
        XCTAssertEqual(wallet.recorded.notified[first]?.dropFirst(500).first, BlockHeight(nu8 + window * 501 - 1))
    }

    /// Unmined transactions in the reply to a request for mined history are not stored.
    func testUnminedTransactionsAreLeftOutOfMinedHistory() async throws {
        let wallet = PostQuantumHistoryWallet(addresses: [first], tip: nu8 + 100)
        let rustBackend = rustBackend(for: wallet)
        let service = service(for: wallet, supported: true) { continuation in
            continuation.yield(Self.minedTransaction(at: 0))
            continuation.yield(Self.minedTransaction(at: UInt64(nu8 + 7)))
            continuation.finish()
        }

        _ = try await makeEnhancer(rustBackend: rustBackend, service: service).enhance(at: 0...1) { _ in }

        XCTAssertEqual(wallet.recorded.stored.first?.map(\.minedHeight), [nu8 + 7])
        XCTAssertEqual(wallet.recorded.notified[first], [BlockHeight(nu8 + 100)])
    }
}
