//
//  ExchangeRateFetchTests.swift
//  ZODLSwiftWalletSDK
//
//  The exchange-rate fetch retries within one overall deadline.
//

import Foundation
import os
import XCTest
@testable import ZODLSwiftWalletSDK

final class ExchangeRateFetchTests: XCTestCase {
    func testAFailedExchangeRateAttemptIsRetried() async throws {
        let clock = OSAllocatedUnfairLock(initialState: UInt64(0))
        let deadlines = OSAllocatedUnfairLock(initialState: [UInt64]())
        let rate = try await ExchangeRateFetch.run(
            nowMilliseconds: { clock.withLock { $0 } },
            sleepMilliseconds: { delay in clock.withLock { $0 += delay } }
        ) { _, deadline -> Int in
            let attempt = deadlines.withLock { list -> Int in
                list.append(deadline)
                return list.count
            }
            clock.withLock { $0 += 2_000 }
            if attempt == 1 { throw URLError(.networkConnectionLost) }
            return 42
        }
        XCTAssertEqual(rate, 42)
        XCTAssertEqual(deadlines.withLock { $0 }, [30_000, 30_000])
    }

    func testTheExchangeRateFetchEndsWithinItsOverallDeadline() async throws {
        let clock = OSAllocatedUnfairLock(initialState: UInt64(0))
        let deadlines = OSAllocatedUnfairLock(initialState: [UInt64]())
        do {
            _ = try await ExchangeRateFetch.run(
                nowMilliseconds: { clock.withLock { $0 } },
                sleepMilliseconds: { delay in clock.withLock { $0 += delay } }
            ) { _, deadline -> Int in
                deadlines.withLock { $0.append(deadline) }
                // Each attempt runs to its deadline.
                clock.withLock { $0 += deadline }
                throw URLError(.timedOut)
            }
            XCTFail("every attempt failed")
        } catch {
            XCTAssertEqual((error as? URLError)?.code, .timedOut)
        }
        // 30 s, a 1 s backoff, then what is left of the 60 s.
        XCTAssertEqual(deadlines.withLock { $0 }, [30_000, 29_000])
        XCTAssertLessThanOrEqual(clock.withLock { $0 }, ExchangeRateFetch.overallTimeoutMilliseconds)
    }

    func testTheExchangeRateFetchMakesAtMostThreeAttempts() async throws {
        let clock = OSAllocatedUnfairLock(initialState: UInt64(0))
        let attempts = OSAllocatedUnfairLock(initialState: 0)
        do {
            _ = try await ExchangeRateFetch.run(
                nowMilliseconds: { clock.withLock { $0 } },
                sleepMilliseconds: { delay in clock.withLock { $0 += delay } }
            ) { _, _ -> Int in
                attempts.withLock { $0 += 1 }
                throw URLError(.cannotConnectToHost)
            }
            XCTFail("every attempt failed")
        } catch {
            XCTAssertEqual((error as? URLError)?.code, .cannotConnectToHost, "the last error is returned")
        }
        XCTAssertEqual(attempts.withLock { $0 }, ExchangeRateFetch.maxAttempts)
        XCTAssertEqual(clock.withLock { $0 }, 3_000, "backoff of 1 s, then 2 s")
    }

    func testAnAttemptIsNotStartedWhenTheRateIsNoLongerWanted() async throws {
        let clock = OSAllocatedUnfairLock(initialState: UInt64(0))
        let attempts = OSAllocatedUnfairLock(initialState: [Int]())
        do {
            _ = try await ExchangeRateFetch.run(
                nowMilliseconds: { clock.withLock { $0 } },
                sleepMilliseconds: { delay in clock.withLock { $0 += delay } },
                shouldAttempt: { attempts.withLock { $0.isEmpty } }
            ) { index, _ -> Int in
                attempts.withLock { $0.append(index) }
                throw URLError(.networkConnectionLost)
            }
            XCTFail("the first attempt failed and no other was wanted")
        } catch {
            XCTAssertEqual((error as? URLError)?.code, .networkConnectionLost)
        }
        XCTAssertEqual(attempts.withLock { $0 }, [0])
    }

    func testAnErrorThatEndsTheFetchIsNotRetried() async throws {
        let clock = OSAllocatedUnfairLock(initialState: UInt64(0))
        let attempts = OSAllocatedUnfairLock(initialState: 0)
        do {
            _ = try await ExchangeRateFetch.run(
                nowMilliseconds: { clock.withLock { $0 } },
                sleepMilliseconds: { delay in clock.withLock { $0 += delay } },
                endsFetch: { $0 is TorTransitionState.Failure }
            ) { _, _ -> Int in
                attempts.withLock { $0 += 1 }
                throw TorTransitionState.Failure.routeUnavailable
            }
            XCTFail("the route is gone")
        } catch {
            XCTAssertEqual(error as? TorTransitionState.Failure, .routeUnavailable)
        }
        XCTAssertEqual(attempts.withLock { $0 }, 1)
        XCTAssertEqual(clock.withLock { $0 }, 0, "no backoff after an error that ends the fetch")
    }

    func testTheAttemptsGetTheirIndex() async throws {
        let clock = OSAllocatedUnfairLock(initialState: UInt64(0))
        let indices = OSAllocatedUnfairLock(initialState: [Int]())
        let rate = try await ExchangeRateFetch.run(
            nowMilliseconds: { clock.withLock { $0 } },
            sleepMilliseconds: { delay in clock.withLock { $0 += delay } }
        ) { index, _ -> Int in
            indices.withLock { $0.append(index) }
            if index < 2 { throw URLError(.timedOut) }
            return 7
        }
        XCTAssertEqual(rate, 7)
        XCTAssertEqual(indices.withLock { $0 }, [0, 1, 2])
    }
}
