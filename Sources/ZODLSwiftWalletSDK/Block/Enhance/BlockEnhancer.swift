//
//  CompactBlockEnhancement.swift
//  ZODLSwiftWalletSDK
//
//  Created by Francisco Gindre on 4/10/20.
//

import Foundation

public struct EnhancementProgress: Equatable {
    /// total transactions that were detected in the `range`
    public let totalTransactions: Int
    /// enhanced transactions so far
    public let enhancedTransactions: Int
    /// last found transaction
    public let lastFoundTransaction: ZcashTransaction.Overview?
    /// block range that's being enhanced
    public let range: CompactBlockRange
    /// whether this transaction can be considered `newly mined` and not part of the
    /// wallet catching up to stale and uneventful blocks.
    public let newlyMined: Bool

    public init(
        totalTransactions: Int,
        enhancedTransactions: Int,
        lastFoundTransaction: ZcashTransaction.Overview?,
        range: CompactBlockRange,
        newlyMined: Bool
    ) {
        self.totalTransactions = totalTransactions
        self.enhancedTransactions = enhancedTransactions
        self.lastFoundTransaction = lastFoundTransaction
        self.range = range
        self.newlyMined = newlyMined
    }

    public var progress: Float {
        totalTransactions > 0 ? Float(enhancedTransactions) / Float(totalTransactions) : 0
    }

    public static var zero: EnhancementProgress {
        EnhancementProgress(totalTransactions: 0, enhancedTransactions: 0, lastFoundTransaction: nil, range: 0...0, newlyMined: false)
    }

    public static func == (lhs: EnhancementProgress, rhs: EnhancementProgress) -> Bool {
        return
            lhs.totalTransactions == rhs.totalTransactions &&
            lhs.enhancedTransactions == rhs.enhancedTransactions &&
            lhs.lastFoundTransaction?.rawID == rhs.lastFoundTransaction?.rawID &&
            lhs.range == rhs.range
    }
}

protocol BlockEnhancer {
    func enhance(at range: CompactBlockRange, didEnhance: @escaping (EnhancementProgress) async -> Void) async throws -> [ZcashTransaction.Overview]?
}

/// What a server's reply to one post-quantum history request holds.
private enum PostQuantumHistoryReply {
    /// The whole reply, within every limit.
    case complete([PostQuantumHistoryTransaction])
    /// The reply passed `BlockEnhancerImpl.maxPostQuantumHistoryTransactions`; it was read no further.
    case tooManyTransactions
}

struct BlockEnhancerImpl {
    /// The most blocks one post-quantum history request is asked of a server over: the default transaction expiry delta of
    /// 120 blocks, plus one, as Slipstream asks. librustzcash issues a request from the first unchecked height through the
    /// chain tip, so a wallet far behind has a request over thousands of blocks; only its first `postQuantumHistoryWindow`
    /// blocks are asked, and the rest is the wallet's next request once this one is recorded as checked. This bounds a
    /// reply, and with `maxPostQuantumHistoryTransactions` and `postQuantumHistoryByteBudget(blocks:)` what it can cost.
    static let postQuantumHistoryWindow: UInt32 = 121

    /// The most transactions read from a server's reply to a post-quantum history request over more than one block, as
    /// Slipstream reads: 100 transactions in each block of the widest range a request is asked over, which is
    /// `postQuantumHistoryWindow` blocks. Every transaction of a reply is parsed before any is stored, so the reply is
    /// bounded in memory. A longer reply is not stored: the request is asked again over its first half, until a reply
    /// fits. A reply over a single block has no count limit, since it cannot be split further.
    static let maxPostQuantumHistoryTransactions = 12_100

    /// The longest transaction the consensus rules allow, in bytes. A transaction must fit in a block, and a block holds at
    /// most 2,000,000 bytes: `MAX_BLOCK_SIZE` in § 7.6 of the Zcash protocol specification, which librustzcash names
    /// `zcash_protocol::constants::MAX_BLOCK_BYTES`. A longer transaction in a reply comes only from a broken or malicious
    /// server; it fails the request before it is kept.
    static let maxTransactionBytes = 2_000_000

    /// The fewest bytes charged to a reply's byte budget for each transaction the reply delivers, kept or dropped, whatever
    /// its length. No transaction format mined since Sapling is shorter: a v4 transaction with no inputs or outputs is 29
    /// bytes, and a v5 one is 25 bytes (ZIP 225). So no honest reply is affected, while a reply of one block, which has no
    /// count limit, holds at most 100,000 transactions (`maxTransactionBytes` / 20).
    static let minTransactionBytes = 20

    /// The most bytes of transactions charged for a server's reply to a post-quantum history request over `blocks` blocks: the
    /// whole block space of those blocks, at most `maxTransactionBytes` each. A post-quantum history request asks only for
    /// mined transactions, so every transaction kept from an honest reply was mined in one of those blocks, and no honest
    /// reply is longer. For the widest range a request is asked over, `postQuantumHistoryWindow` (121) blocks, this is
    /// 242,000,000 bytes. Without this budget, `maxPostQuantumHistoryTransactions` transactions of the longest
    /// kind would be 24.2 GB. A longer reply fails the request, and nothing of it is stored. The product saturates
    /// instead of trapping.
    static func postQuantumHistoryByteBudget(blocks: UInt32) -> Int {
        let (budget, overflow) = Int(blocks).multipliedReportingOverflow(by: maxTransactionBytes)
        return overflow ? Int.max : budget
    }

    /// The most rounds of post-quantum history requests one enhance pass answers. One round serves one
    /// `postQuantumHistoryWindow` slice (one transaction-expiry interval) of each account's single post-quantum address (a
    /// ZIP 333 window of 1), so one pass covers about 60,500 blocks, as the Android SDK's cap of 500 does. The rest
    /// continues on the next pass.
    static let maxPostQuantumHistoryRounds = 500

    /// The limits a server's reply to a post-quantum history request over `blocks` blocks is read within. A transport that
    /// reads a reply in one call is given them, so that it reads no further than the transaction this pass stops at.
    static func postQuantumHistoryLimits(blocks: UInt32) -> PostQuantumHistoryLimits {
        PostQuantumHistoryLimits(
            maxTransactions: blocks > 1 ? maxPostQuantumHistoryTransactions : nil,
            byteBudget: postQuantumHistoryByteBudget(blocks: blocks),
            maxTransactionBytes: maxTransactionBytes,
            minTransactionBytes: minTransactionBytes
        )
    }

    let blockDownloaderService: BlockDownloaderService
    let rustBackend: ZcashRustBackendWelding
    let transactionRepository: TransactionRepository
    let metrics: SDKMetrics
    let service: LightWalletService
    let logger: Logger
    let sdkFlags: SDKFlags
    /// The network the wallet is on, which a post-quantum history request over the direct Tor connection names.
    let networkType: NetworkType
}

/// Whether the connected server can be asked for post-quantum history, as far as one enhance pass knows.
private enum PostQuantumHistoryServer {
    /// The server has not been asked yet in this pass.
    case notAsked
    /// The server accepts the lookup addresses of post-quantum receivers.
    case supported
    /// The server does not, or could not be asked.
    case unavailable
}

extension BlockEnhancerImpl: BlockEnhancer {
    /// Reports a sent transaction that has just transitioned from unmined to mined through
    /// `didEnhance` — the upstream producer of `SynchronizerEvent.minedTransaction`
    /// (`EnhanceAction`). This callback had not been invoked since the adoption of transaction
    /// data requests, which silently killed that event in production.
    private func notifyNewlyMined(
        rawID: Data,
        wasMined: Bool,
        enhancedTransactions: Int,
        totalTransactions: Int,
        range: CompactBlockRange,
        didEnhance: @escaping (EnhancementProgress) async -> Void
    ) async {
        guard !wasMined else { return }
        guard
            let overview = try? await transactionRepository.find(rawID: rawID),
            overview.minedHeight != nil,
            overview.isSentTransaction
        else { return }
        await didEnhance(
            EnhancementProgress(
                totalTransactions: totalTransactions,
                enhancedTransactions: enhancedTransactions,
                lastFoundTransaction: overview,
                range: range,
                newlyMined: true
            )
        )
    }

    // swiftlint:disable:next cyclomatic_complexity
    func enhance(at range: CompactBlockRange, didEnhance: @escaping (EnhancementProgress) async -> Void) async throws -> [ZcashTransaction.Overview]? {
        try Task.checkCancellation()

        logger.debug("Started Enhancing range: \(range)")

        // fetch transactions
        do {
            let listedRequests = try await rustBackend.transactionDataRequests()

            guard !listedRequests.isEmpty else {
                logger.debug("No transaction data requests detected.")
                logger.sync("No transaction data requests detected.")
                return nil
            }

            // Post-quantum history requests are answered on their own, after the others, because a reply must be stored as
            // a whole and recorded as checked only once it is.
            let transactionDataRequests = listedRequests.filter { !$0.isPostQuantumHistoryRequest }
            let postQuantumRequestCount = listedRequests.count - transactionDataRequests.count

            let cycleID = String(UUID().uuidString.prefix(6))
            logger.info(
                "BlockEnhancer cycle started [\(cycleID)] requests=\(transactionDataRequests.count) post_quantum_requests=\(postQuantumRequestCount)"
            )

            for index in 0 ..< transactionDataRequests.count {
                let transactionDataRequest = transactionDataRequests[index]
                let reqID = "\(cycleID).\(index)"
                let typeName = transactionDataRequest.typeName
                var retry = true
                var retries = 0
                let maxRetries = 5

                while retry && retries < maxRetries {
                    try Task.checkCancellation()
                    logger.info("BlockEnhancer [\(reqID)] type=\(typeName) attempt=\(retries + 1)")
                    do {
                        switch transactionDataRequest {
                        case .getStatus(let txId):
                            let response = try await blockDownloaderService.fetchTransaction(
                                txId: txId.data,
                                mode: await sdkFlags.ifTor(ServiceMode.txIdGroup(prefix: "fetch", txId: txId.data))
                            )
                            logger.info("BlockEnhancer [\(reqID)] fetch returned status=\(response.status) has_tx=\(response.tx != nil)")

                            if response.status == .txidNotRecognized {
                                try await rustBackend.setTransactionStatus(txId: txId.data, status: response.status)
                                logger.info("BlockEnhancer [\(reqID)] setTransactionStatus called (txidNotRecognized)")
                            } else if let fetchedTransaction = response.tx {
                                try await rustBackend.setTransactionStatus(txId: fetchedTransaction.rawID, status: response.status)
                                logger.info("BlockEnhancer [\(reqID)] setTransactionStatus called (status=\(response.status))")
                                // A GetStatus request only exists for a transaction whose
                                // `mined_height` is NULL, so a mined answer is by definition a
                                // nil→mined transition.
                                if case .mined = response.status {
                                    await notifyNewlyMined(
                                        rawID: fetchedTransaction.rawID,
                                        wasMined: false,
                                        enhancedTransactions: index + 1,
                                        totalTransactions: transactionDataRequests.count,
                                        range: range,
                                        didEnhance: didEnhance
                                    )
                                }
                            }
                            retry = false

                        case .enhancement(let txId):
                            let response = try await blockDownloaderService.fetchTransaction(
                                txId: txId.data,
                                mode: await sdkFlags.ifTor(ServiceMode.txIdGroup(prefix: "fetch", txId: txId.data))
                            )
                            let hasMined = response.tx?.minedHeight != nil
                            logger.info("BlockEnhancer [\(reqID)] fetch returned status=\(response.status) has_tx=\(response.tx != nil) has_mined_height=\(hasMined)")

                            if response.status == .txidNotRecognized {
                                try await rustBackend.setTransactionStatus(txId: txId.data, status: .txidNotRecognized)
                                logger.info("BlockEnhancer [\(reqID)] setTransactionStatus called (txidNotRecognized)")
                            } else if let fetchedTransaction = response.tx {
                                // Whether the wallet already knew this transaction as mined must be
                                // read BEFORE the store below flips it — the `.minedTransaction`
                                // event means a transition, not a state.
                                let wasMined = (try? await transactionRepository.find(rawID: txId.data))?.minedHeight != nil
                                _ = try await rustBackend.decryptAndStoreTransaction(
                                    txBytes: fetchedTransaction.raw.bytes,
                                    minedHeight: fetchedTransaction.minedHeight
                                )
                                logger.info("BlockEnhancer [\(reqID)] decryptAndStoreTransaction called has_mined_height=\(hasMined)")
                                if fetchedTransaction.minedHeight != nil {
                                    await notifyNewlyMined(
                                        rawID: txId.data,
                                        wasMined: wasMined,
                                        enhancedTransactions: index + 1,
                                        totalTransactions: transactionDataRequests.count,
                                        range: range,
                                        didEnhance: didEnhance
                                    )
                                }
                            }
                            retry = false

                        case .transactionsInvolvingAddress(let tia):
                            // TODO: [#1554] Remove this guard once lightwalletd servers support open-ended ranges.
                            guard tia.blockRangeEnd != nil else {
                                logger.error("transactionsInvolvingAddress \(tia) is missing blockRangeEnd, ignoring the request.")
                                retry = false
                                continue
                            }

                            // TODO: [#1551] Support this.
                            if tia.requestAt != nil {
                                logger.error("transactionsInvolvingAddress \(tia) has requestAt set, ignoring the unsupported request.")
                                retry = false
                                continue
                            }

                            // TODO: [#1552] Support the OutputStatusFilter
                            if tia.outputStatusFilter == .unspent {
                                retry = false
                                continue
                            }

                            var filter = TransparentAddressBlockFilter()
                            filter.address = tia.address
                            filter.range = if let blockRangeEnd = tia.blockRangeEnd {
                                BlockRange(startHeight: Int(tia.blockRangeStart), endHeight: Int(blockRangeEnd - 1))
                            } else {
                                BlockRange(startHeight: Int(tia.blockRangeStart))
                            }

                            // Wallet-identifying: its own Tor circuit when Tor is on.
                            let stream = try service.getTaddressTransactions(filter, mode: await sdkFlags.ifTor(.uniqueTor))

                            for try await rawTransaction in stream {
                                let minedHeight = BlockHeight(minedServerHeight: rawTransaction.height).map { UInt32($0) }

                                // Ignore transactions that don't match the status filter.
                                if (tia.txStatusFilter == .mined && minedHeight == nil) || (tia.txStatusFilter == .mempool && minedHeight != nil) {
                                    continue
                                }

                                _ = try await rustBackend.decryptAndStoreTransaction(
                                    txBytes: rawTransaction.data.bytes,
                                    minedHeight: minedHeight
                                )
                            }
                            retry = false
                        }
                    } catch let error as CancellationError {
                        // A stop is not a failed attempt, so it is not retried.
                        throw error
                    } catch {
                        retries += 1
                        logger.error("BlockEnhancer [\(reqID)] type=\(typeName) attempt=\(retries) error_type=\(String(describing: type(of: error)))")
                    }
                }

                if retry {
                    logger.error("BlockEnhancer [\(reqID)] type=\(typeName) retry exhausted after \(maxRetries) attempts; will retry on next sync cycle")
                }
            }

            if postQuantumRequestCount > 0 {
                try await answerPostQuantumHistoryRequests(cycleID: cycleID, now: Date())
            }

            logger.info("BlockEnhancer cycle complete [\(cycleID)]")
        } catch let error as CancellationError {
            throw error
        } catch {
            logger.error("error enhancing transactions! \(error)")
            throw error
        }

        if Task.isCancelled {
            logger.debug("Warning: compactBlockEnhancement on range \(range) cancelled")
        }

        return (try? await transactionRepository.find(in: range, limit: Int.max, kind: .all))
    }
}

extension BlockEnhancerImpl {
    /// Answers the wallet's post-quantum history requests from the server, in rounds, until no request advances or
    /// `maxPostQuantumHistoryRounds` is reached. Each round asks for the first `postQuantumHistoryWindow` blocks of the
    /// request for each account's single post-quantum address, so the rest of a long history continues on the next pass.
    /// A stopped sync records nothing of the request it was reading and ends the pass.
    ///
    /// A request is recorded as checked only after the server's whole reply to it is stored. A request the server cannot
    /// serve, whose reply fails or holds more bytes than its blocks can, or whose `requestAt` is still ahead of `now` is
    /// left for a later pass, and nothing of it is recorded. Log lines name no address.
    private func answerPostQuantumHistoryRequests(cycleID: String, now: Date) async throws {
        var server = PostQuantumHistoryServer.notAsked
        // A request that fails is not asked again in this pass, so that a server that fails it cannot keep the pass busy.
        var failed: Set<String> = []

        for round in 1...Self.maxPostQuantumHistoryRounds {
            try Task.checkCancellation()
            let requests = try await rustBackend.transactionDataRequests().compactMap { request -> TransactionsInvolvingAddress? in
                guard case let .transactionsInvolvingAddress(tia) = request, tia.isPostQuantum else {
                    return nil
                }
                return tia
            }

            var advanced = false
            for (index, request) in requests.enumerated() where !failed.contains(request.address) {
                try Task.checkCancellation()
                let reqID = "\(cycleID).pq\(round).\(index)"
                // The wallet asks to be answered no earlier than this, to decorrelate its requests.
                if let requestAt = request.requestAt, requestAt > now {
                    continue
                }
                // The wallet bounds every post-quantum history request, so one without a block to check is not answered.
                guard let blockRangeEnd = request.blockRangeEnd, blockRangeEnd > request.blockRangeStart else {
                    continue
                }

                if case .notAsked = server {
                    server = await postQuantumHistoryServer(cycleID: cycleID)
                }
                guard case .supported = server else {
                    logger.info("BlockEnhancer [\(cycleID)] post-quantum history skipped: the server does not support it")
                    return
                }

                do {
                    try await answerPostQuantumHistoryRequest(request, blockRangeEnd: blockRangeEnd)
                    advanced = true
                    logger.info("BlockEnhancer [\(reqID)] post-quantum history recorded")
                } catch let error as CancellationError {
                    throw error
                } catch {
                    failed.insert(request.address)
                    logger.error("BlockEnhancer [\(reqID)] post-quantum history not recorded: \(error.addressFreeDescription)")
                }
            }

            guard advanced else {
                return
            }
        }

        logger.info("BlockEnhancer [\(cycleID)] post-quantum history stopped after \(Self.maxPostQuantumHistoryRounds) rounds")
    }

    /// Asks the server, once per pass, whether it can be asked for post-quantum history.
    private func postQuantumHistoryServer(cycleID: String) async -> PostQuantumHistoryServer {
        do {
            let info = try await service.getInfo(mode: await sdkFlags.ifTor(.defaultTor))
            return info.pqTransparentSupport ? PostQuantumHistoryServer.supported : PostQuantumHistoryServer.unavailable
        } catch {
            logger.error("BlockEnhancer [\(cycleID)] server info unavailable: \(error.addressFreeDescription)")
            return PostQuantumHistoryServer.unavailable
        }
    }

    /// Fetches the server's whole reply to `request`, stores it, and records the request as checked through the last height
    /// of the range actually asked, which is at most the first `postQuantumHistoryWindow` blocks of the request. A reply
    /// over more than one block that passes `maxPostQuantumHistoryTransactions` is read no further and stored nowhere:
    /// the same request is asked again over its first half, `max(1, n / 2)` of its `n` blocks, until a reply fits. The
    /// rest of the request is the wallet's next request. A reply that passes `maxTransactionBytes` or
    /// `postQuantumHistoryByteBudget(blocks:)` fails the request.
    private func answerPostQuantumHistoryRequest(_ request: TransactionsInvolvingAddress, blockRangeEnd: UInt32) async throws {
        // librustzcash asks for the whole range up to the chain tip, so only its first window is asked. The addition
        // saturates, so a start near the top of the height range cannot trap.
        let (windowEnd, overflow) = request.blockRangeStart.addingReportingOverflow(Self.postQuantumHistoryWindow)
        var end = overflow ? blockRangeEnd : min(blockRangeEnd, windowEnd)
        while true {
            switch try await fetchPostQuantumHistory(request, blockRangeEnd: end) {
            case let .complete(reply):
                try await rustBackend.storePostQuantumHistory(reply)
                let asked = TransactionsInvolvingAddress(
                    address: request.address,
                    isPostQuantum: request.isPostQuantum,
                    blockRangeStart: request.blockRangeStart,
                    blockRangeEnd: end,
                    requestAt: request.requestAt,
                    txStatusFilter: request.txStatusFilter,
                    outputStatusFilter: request.outputStatusFilter
                )
                try await rustBackend.notifyAddressChecked(asked, asOf: BlockHeight(end) - 1)
                return
            case .tooManyTransactions:
                try Task.checkCancellation()
                let blocks = end - request.blockRangeStart
                end = request.blockRangeStart + max(1, blocks / 2)
                logger.info("BlockEnhancer post-quantum history window too busy, asking again over \(end - request.blockRangeStart) blocks")
            }
        }
    }

    /// Fetches the server's reply to `request` over `[blockRangeStart, blockRangeEnd)`, bounded by
    /// `postQuantumHistoryLimits(blocks:)`: `maxPostQuantumHistoryTransactions` (when more than one block is asked about),
    /// `maxTransactionBytes` and `postQuantumHistoryByteBudget(blocks:)`. Throws `CancellationError` when its task is
    /// cancelled before the reply's end, even when the stream ended without an error.
    private func fetchPostQuantumHistory(
        _ request: TransactionsInvolvingAddress,
        blockRangeEnd: UInt32
    ) async throws -> PostQuantumHistoryReply {
        // The one value of the limits, which this loop applies and the service is given, so that a transport that reads the
        // reply in one call cannot read further or stop sooner than this loop decides.
        let limits = Self.postQuantumHistoryLimits(blocks: blockRangeEnd - request.blockRangeStart)

        var filter = TransparentAddressBlockFilter()
        filter.address = request.address
        filter.range = BlockRange(startHeight: Int(request.blockRangeStart), endHeight: Int(blockRangeEnd - 1))

        // Wallet-identifying: its own Tor circuit when Tor is on. The limits are those this loop applies: a transport that
        // reads the reply in one call, as the direct Tor connection does, reads it no further than the transaction this loop
        // stops at, so the loop decides on it as on a stream.
        let stream = try service.getPostQuantumHistory(
            filter,
            limits: limits,
            networkType: networkType,
            mode: await sdkFlags.ifTor(.uniqueTor)
        )

        var reply: [PostQuantumHistoryTransaction] = []
        var received = 0
        var chargedBytes = 0
        for try await rawTransaction in stream {
            received += 1
            if let maxTransactions = limits.maxTransactions, received > maxTransactions {
                return .tooManyTransactions
            }
            guard rawTransaction.data.count <= limits.maxTransactionBytes else {
                throw ZcashError.compactBlockProcessorPostQuantumHistoryTransactionTooLarge
            }

            // Every transaction the reply delivers is charged, whether it is kept or dropped below, and before it is copied, so
            // that neither what the reply keeps nor the work it costs passes the budget, whatever the transaction's length.
            chargedBytes += max(rawTransaction.data.count, limits.minTransactionBytes)
            guard chargedBytes <= limits.byteBudget else {
                throw ZcashError.compactBlockProcessorPostQuantumHistoryReplyTooLarge
            }

            let minedHeight: UInt32?
            if let height = BlockHeight(minedServerHeight: rawTransaction.height) {
                guard let height = UInt32(exactly: height) else {
                    throw ZcashError.compactBlockProcessorServerBlockHeightOutOfRange
                }
                minedHeight = height
            } else {
                minedHeight = nil
            }

            // Ignore transactions that don't match the status filter.
            if (request.txStatusFilter == .mined && minedHeight == nil) || (request.txStatusFilter == .mempool && minedHeight != nil) {
                continue
            }

            reply.append(PostQuantumHistoryTransaction(rawTransaction: rawTransaction.data.bytes, minedHeight: minedHeight))
        }

        // A stream ends without an error when its reader is cancelled, so a reply that a stop cut short would otherwise read
        // as whole and be recorded.
        try Task.checkCancellation()
        return .complete(reply)
    }
}

extension TransactionDataRequest {
    /// Whether this asks for the history of a post-quantum receiver.
    var isPostQuantumHistoryRequest: Bool {
        guard case let .transactionsInvolvingAddress(tia) = self else {
            return false
        }
        return tia.isPostQuantum
    }

    /// Short, non-PII label for diagnostic logging.
    var typeName: String {
        switch self {
        case .getStatus: return "getStatus"
        case .enhancement: return "enhancement"
        case .transactionsInvolvingAddress: return "transactionsInvolvingAddress"
        }
    }
}
