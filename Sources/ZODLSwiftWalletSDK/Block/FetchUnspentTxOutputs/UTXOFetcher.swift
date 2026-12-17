//
//  UTXOFetcher.swift
//  ZODLSwiftWalletSDK
//
//  Created by Francisco Gindre on 6/2/21.
//

import Foundation

enum UTXOFetcherError: Error {
    case clearingFailed(_ error: Error?)
    case fetchFailed(error: Error)
}

struct UTXOFetcherConfig {
    let walletBirthdayProvider: () async -> BlockHeight
}

protocol UTXOFetcher {
    func fetch(
        didFetch: @escaping (Float) async -> Void
    ) async throws -> (inserted: [UnspentTransactionOutputEntity], skipped: [UnspentTransactionOutputEntity])
}

struct UTXOFetcherImpl {
    let blockDownloaderService: BlockDownloaderService
    let config: UTXOFetcherConfig
    let rustBackend: ZcashRustBackendWelding
    let metrics: SDKMetrics
    let logger: Logger
    let sdkFlags: SDKFlags
}

extension UTXOFetcherImpl: UTXOFetcher {
    func fetch(
        didFetch: @escaping (Float) async -> Void
    ) async throws -> (inserted: [UnspentTransactionOutputEntity], skipped: [UnspentTransactionOutputEntity]) {
        try Task.checkCancellation()

        let accounts = try await rustBackend.listAccounts()

        var tAddresses: [TransparentAddress] = []
        for account in accounts {
            tAddresses += try await rustBackend.listTransparentReceivers(accountUUID: account.id)
        }

        var utxos: [UnspentTransactionOutputEntity] = []
        // Wallet-identifying: its own Tor circuit when Tor is on.
        let stream: AsyncThrowingStream<UnspentTransactionOutputEntity, Error> = try blockDownloaderService.fetchUnspentTransactionOutputs(
            tAddresses: tAddresses.map { $0.stringEncoded },
            startHeight: BlockHeight(0),
            mode: await sdkFlags.ifTor(.uniqueTor)
        )

        do {
            for try await transaction in stream {
                utxos.append(transaction)
            }
        } catch {
            throw ZcashError.unspentTransactionFetcherStream(error)
        }

        var refreshed: [UnspentTransactionOutputEntity] = []
        var skipped: [UnspentTransactionOutputEntity] = []

        let all = Float(utxos.count)
        var counter = Float(0)
        for utxo in utxos {
            do {
                try await rustBackend.putUnspentTransparentOutput(
                    txid: utxo.txid.bytes,
                    index: utxo.index,
                    script: utxo.script.bytes,
                    value: Int64(utxo.valueZat),
                    height: utxo.height
                )

                refreshed.append(utxo)

                counter += 1
                await didFetch(counter / all)
            } catch {
                logger.error("failed to put utxo - error: \(error)")
                skipped.append(utxo)
            }
        }

        let result = (inserted: refreshed, skipped: skipped)

        await refreshPostQuantumCoins(of: accounts.map { $0.id })

        if Task.isCancelled {
            logger.debug("Warning: fetchUnspentTxOutputs cancelled")
        }

        return result
    }
}

// MARK: - Post-quantum coins

extension UTXOFetcherImpl {
    /// The most rounds of post-quantum coin queries one pass sends for one account. Storing a coin makes the wallet watch
    /// the receivers after it at once, and a server that was asked about a receiver's lookup address can make up a coin
    /// for it that passes every check, so without a cap a misbehaving server could keep the sync asking, one more window
    /// of receivers each round. A server that answers honestly is done in a few rounds; the rest of a longer refresh
    /// continues on the next pass.
    static let maxPostQuantumUTXORounds = 32

    /// Refreshes the unspent coins of the post-quantum receivers that each of `accounts` watches, as librustzcash's own
    /// sync does, from NU8 on. Only a server that advertises post-quantum transparent support is asked, and it is asked
    /// about its support once per pass, only when some account has receivers to ask about. Storing a coin can make the
    /// wallet watch more receivers, so after each query the account's receivers are read again and those not asked
    /// about yet in this pass are asked about, from the same start, until none is new or `maxPostQuantumUTXORounds`
    /// queries were sent for the account.
    ///
    /// The query goes through the same service, in the same mode, as the legacy refresh, and is refused where that is.
    /// It never throws: a failure, a misbehaving reply included, is logged without any address and ends that account's
    /// refresh for this pass, and the next pass tries again. A stopped sync asks the server nothing more. The coins it
    /// stores are not part of the legacy result.
    func refreshPostQuantumCoins(of accounts: [AccountUUID]) async {
        var queries: [(account: AccountUUID, query: GetAddressUtxosArg)] = []
        for account in accounts {
            do {
                if let query = try await rustBackend.postQuantumUTXOQuery(accountUUID: account) {
                    queries.append((account: account, query: query))
                }
            } catch {
                logger.error("UTXOFetcher post-quantum refresh of an account skipped: \(error.addressFreeDescription)")
            }
        }

        guard !queries.isEmpty else {
            return
        }
        guard !Task.isCancelled else {
            logger.debug("UTXOFetcher post-quantum refresh cancelled")
            return
        }
        guard await serverServesPostQuantumCoins() else {
            return
        }

        for (account, query) in queries {
            guard !Task.isCancelled else {
                return
            }
            await refreshPostQuantumCoins(of: account, startingWith: query)
        }
    }

    /// Whether the server advertises post-quantum transparent support. A server that cannot be asked does not.
    private func serverServesPostQuantumCoins() async -> Bool {
        do {
            let info = try await blockDownloaderService.getInfo(mode: await sdkFlags.ifTor(.defaultTor))
            if !info.pqTransparentSupport {
                logger.debug("UTXOFetcher post-quantum refresh skipped: the server does not support it")
            }
            return info.pqTransparentSupport
        } catch {
            logger.error("UTXOFetcher post-quantum refresh skipped: server info unavailable: \(error.addressFreeDescription)")
            return false
        }
    }

    /// Asks about the receivers of `first`, stores each reply, and then asks about the receivers the account watches that
    /// were not asked about yet, until none is new, for at most `maxPostQuantumUTXORounds` rounds. A misbehaving reply,
    /// any failure or a stopped sync ends the account's refresh.
    private func refreshPostQuantumCoins(of account: AccountUUID, startingWith first: GetAddressUtxosArg) async {
        var query = first
        var asked: Set<String> = []
        do {
            for _ in 1...Self.maxPostQuantumUTXORounds {
                guard !Task.isCancelled else {
                    logger.debug("UTXOFetcher post-quantum refresh cancelled")
                    return
                }
                var request = query
                request.addresses = query.addresses.filter { !asked.contains($0) }
                guard !request.addresses.isEmpty else {
                    return
                }
                asked.formUnion(request.addresses)

                // Wallet-identifying: its own Tor circuit when Tor is on, as the legacy refresh.
                let replies = try blockDownloaderService.fetchUnspentTransactionOutputReplies(
                    request,
                    mode: await sdkFlags.ifTor(.uniqueTor)
                )
                for try await reply in replies {
                    let storage = try await rustBackend.putPostQuantumUnspentTransparentOutput(
                        accountUUID: account,
                        query: request,
                        reply: reply
                    )
                    if case let .rejected(rejection) = storage {
                        logger.error("UTXOFetcher post-quantum refresh of an account stopped: the server misbehaves (\(rejection.rawValue))")
                        return
                    }
                }

                guard let next = try await rustBackend.postQuantumUTXOQuery(accountUUID: account) else {
                    return
                }
                query = next
            }
            if query.addresses.contains(where: { !asked.contains($0) }) {
                logger.info(
                    "UTXOFetcher post-quantum refresh of an account stopped after \(Self.maxPostQuantumUTXORounds) rounds; the next pass continues"
                )
            }
        } catch is CancellationError {
            logger.debug("UTXOFetcher post-quantum refresh cancelled")
        } catch {
            logger.error("UTXOFetcher post-quantum refresh of an account stopped: \(error.addressFreeDescription)")
        }
    }
}
