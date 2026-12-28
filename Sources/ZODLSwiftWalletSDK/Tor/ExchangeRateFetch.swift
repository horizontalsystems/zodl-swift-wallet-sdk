//
//  ExchangeRateFetch.swift
//  ZODLSwiftWalletSDK
//

import Foundation

/// Fetches the ZEC/USD rate over Tor, retrying a failed attempt, all within ``overallTimeoutMilliseconds``.
///
/// One attempt asks several exchanges at once over Tor; it can fail on a bad circuit and work on the next try, which
/// the caller makes on a fresh isolated client (a retry on the same client normally gets the same circuit). The
/// deadline of each attempt is enforced in the native call (it gets what is left of the overall deadline, at most
/// ``attemptTimeoutMilliseconds``): a blocking native call does not end when its task is cancelled, so a Swift-side
/// timeout alone would not bound it. In the native call each exchange is cut before the attempt's deadline, so a
/// silent exchange counts as one failed source. Before, a fetch made one attempt with no deadline of its own.
enum ExchangeRateFetch {
    /// Attempts in all, the first included.
    static let maxAttempts = 3
    /// One attempt; this cuts a stuck one.
    static let attemptTimeoutMilliseconds: UInt64 = 30_000
    /// The whole fetch, retries and backoff included.
    static let overallTimeoutMilliseconds: UInt64 = 60_000
    /// The wait before the second attempt, doubled before each later one.
    static let initialBackoffMilliseconds: UInt64 = 1_000

    /// Runs `attempt` with its index (from 0) and the deadline it gets, in milliseconds, until one succeeds, the
    /// attempts run out, the overall deadline leaves no room for another attempt after its backoff, `shouldAttempt`
    /// returns `false` before an attempt (the rate is no longer wanted), or an attempt throws an error `endsFetch`
    /// accepts (the route is gone). Throws the last error, or `CancellationError` when no attempt was made.
    static func run<T>(
        nowMilliseconds: () -> UInt64 = { DispatchTime.now().uptimeNanoseconds / 1_000_000 },
        sleepMilliseconds: (UInt64) async throws -> Void = { try await Task.sleep(nanoseconds: $0 * 1_000_000) },
        shouldAttempt: () async -> Bool = { true },
        endsFetch: (Error) -> Bool = { _ in false },
        attempt: (_ index: Int, _ timeoutMilliseconds: UInt64) async throws -> T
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
            guard await shouldAttempt() else { throw lastError ?? CancellationError() }
            let remaining = left()
            guard remaining > 0 else { break }
            do {
                return try await attempt(index, min(attemptTimeoutMilliseconds, remaining))
            } catch {
                try Task.checkCancellation()
                lastError = error
                if endsFetch(error) { break }
            }
        }
        throw lastError ?? URLError(.timedOut)
    }
}
