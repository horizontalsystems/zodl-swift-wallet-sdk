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
    /// Refreshes the unspent coins of the post-quantum receivers that each of `accounts` watches, as librustzcash's own
    /// sync does, from NU8 on. Only a server that advertises post-quantum transparent support is asked, and it is asked
    /// about its support once per pass, only when some account has receivers to ask about. Storing a coin can make the
    /// wallet watch more receivers, so after each query the account's receivers are read again and those not asked
    /// about yet in this pass are asked about, from the same start, until none is new.
    ///
    /// The query goes through the same service, in the same mode, as the legacy refresh, and is refused where that is.
    /// It never throws: a failure, a misbehaving reply included, is logged without any address and ends that account's
    /// refresh for this pass, and the next pass tries again. The coins it stores are not part of the legacy result.
    func refreshPostQuantumCoins(of accounts: [AccountUUID]) async {
        var queries: [(account: AccountUUID, query: GetAddressUtxosArg)] = []
        for account in accounts {
            do {
                if let query = try await rustBackend.postQuantumUTXOQuery(accountUUID: account) {
                    queries.append((account: account, query: query))
                }
            } catch {
                logger.error("UTXOFetcher post-quantum refresh of an account skipped: \(Self.addressFreeDescription(of: error))")
            }
        }

        guard !queries.isEmpty, await serverServesPostQuantumCoins() else {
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
            logger.error("UTXOFetcher post-quantum refresh skipped: server info unavailable: \(Self.addressFreeDescription(of: error))")
            return false
        }
    }

    /// Asks about the receivers of `first`, stores each reply, and then asks about the receivers the account watches that
    /// were not asked about yet, until none is new. A misbehaving reply or any failure ends the account's refresh.
    private func refreshPostQuantumCoins(of account: AccountUUID, startingWith first: GetAddressUtxosArg) async {
        var query = first
        var asked: Set<String> = []
        do {
            while true {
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
        } catch is CancellationError {
            logger.debug("UTXOFetcher post-quantum refresh cancelled")
        } catch {
            logger.error("UTXOFetcher post-quantum refresh of an account stopped: \(Self.addressFreeDescription(of: error))")
        }
    }

    /// A description of `error` for the log that carries no address: a server's or the rust layer's error can echo the
    /// lookup addresses it was given.
    private static func addressFreeDescription(of error: Error) -> String {
        if let zcashError = error as? ZcashError {
            return "\(zcashError.code.rawValue) \(zcashError.message)"
        }
        if let postQuantumError = error as? PostQuantumUTXOError {
            return postQuantumError.addressFreeDescription
        }
        return "error_type=\(String(describing: type(of: error)))"
    }
}
