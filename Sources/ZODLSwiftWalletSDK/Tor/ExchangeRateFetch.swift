//
//  ExchangeRateFetch.swift
//  ZODLSwiftWalletSDK
//

import Foundation

/// Fetches the ZEC/USD rate over Tor, retrying a failed attempt, all within ``overallTimeoutMilliseconds``.
///
/// One attempt asks several exchanges at once over Tor; it can fail on a bad circuit and work on the next try. The
/// deadline of each attempt is enforced in the native call (it gets what is left of the overall deadline, at most
/// ``attemptTimeoutMilliseconds``): a blocking native call does not end when its task is cancelled, so a Swift-side
/// timeout alone would not bound it. Before, a fetch made one attempt with no deadline of its own.
enum ExchangeRateFetch {
    /// Attempts in all, the first included.
    static let maxAttempts = 3
    /// One attempt; this cuts a stuck one.
    static let attemptTimeoutMilliseconds: UInt64 = 30_000
    /// The whole fetch, retries and backoff included.
    static let overallTimeoutMilliseconds: UInt64 = 60_000
    /// The wait before the second attempt, doubled before each later one.
    static let initialBackoffMilliseconds: UInt64 = 1_000

    /// Runs `attempt` with the deadline it gets, in milliseconds, until one succeeds, the attempts run out or the
    /// overall deadline leaves no room for another attempt after its backoff. Throws the last error.
    static func run<T>(
        nowMilliseconds: () -> UInt64 = { DispatchTime.now().uptimeNanoseconds / 1_000_000 },
        sleepMilliseconds: (UInt64) async throws -> Void = { try await Task.sleep(nanoseconds: $0 * 1_000_000) },
        attempt: (UInt64) async throws -> T
    ) async throws -> T {
        let start = nowMilliseconds()
        func left() -> UInt64 {
            let elapsed = nowMilliseconds() &- start
            return elapsed >= overallTimeoutMilliseconds ? 0 : overallTimeoutMilliseconds - elapsed
        }
        var backoff = initialBackoffMilliseconds
        var lastError: Error?
        for index in 0 ..< maxAttempts {
            if index > 0 {
                guard left() > backoff else { break }
                try await sleepMilliseconds(backoff)
                backoff *= 2
            }
            let remaining = left()
            guard remaining > 0 else { break }
            do {
                return try await attempt(min(attemptTimeoutMilliseconds, remaining))
            } catch {
                try Task.checkCancellation()
                lastError = error
            }
        }
        throw lastError ?? URLError(.timedOut)
    }
}
