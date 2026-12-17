//
//  PostQuantumUTXO.swift
//  ZODLSwiftWalletSDK
//

import Foundation

/// What `ZcashRustBackendWelding.putPostQuantumUnspentTransparentOutput(accountUUID:query:reply:)` did with one of a
/// server's replies to a query for post-quantum coins.
enum PostQuantumUTXOStorage: Equatable {
    /// The reply answers the query, and its coin is stored.
    case stored
    /// The reply is refused for this reason, and nothing of it is stored. The server misbehaves.
    case rejected(PostQuantumUTXORejection)
}

/// Why a server's reply to a query for post-quantum coins was refused. Each means that the server misbehaves.
enum PostQuantumUTXORejection: String, Equatable {
    /// The coin is mined below the height the query starts at.
    case belowStartHeight
    /// The coin carries post-quantum output data and also a script.
    case scriptOnPostQuantumCoin
    /// The coin's post-quantum output is not of format 0, the only format the wallet knows.
    case unknownFormat
    /// The coin pays a receiver the query did not ask about, as a coin without post-quantum output data does.
    case unrequestedRecipient
    /// The reply does not name the canonical lookup address of the receiver the coin pays.
    case addressMismatch
    /// A field of the reply holds no valid value.
    case malformed
}

/// Why the rust layer could not plan a query for post-quantum coins or store a reply to one. The messages are the
/// rust layer's redacted ones, which never carry an address.
enum PostQuantumUTXOError: Error, Equatable {
    /// `postQuantumUTXOQuery(accountUUID:)` failed: the wallet cannot be read or does not know the account.
    case queryFailed(String)
    /// The query the rust layer returned is not an encoded `GetAddressUtxosArg`.
    case queryUnreadable
    /// `putPostQuantumUnspentTransparentOutput(accountUUID:query:reply:)` failed: the query names an address that is
    /// not the lookup address of a post-quantum receiver, or the wallet failed to store the coin. Nothing is stored.
    case storeFailed(String)
    /// The rust layer returned a result this SDK does not know.
    case unknownResult(Int32)

    /// A description that carries no address, for the log. `Error.addressFreeDescription` uses it.
    var logDescription: String {
        switch self {
        case let .queryFailed(message):
            return "the query could not be planned: \(message)"
        case .queryUnreadable:
            return "the planned query could not be read"
        case let .storeFailed(message):
            return "the reply could not be stored: \(message)"
        case let .unknownResult(result):
            return "the reply was answered with the unknown result \(result)"
        }
    }
}
