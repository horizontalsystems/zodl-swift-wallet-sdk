//
//  TorGroupExpiryTests.swift
//  ZODLSwiftWalletSDK
//
//  The Tor connections of a group expire.
//

import Foundation
import os
import XCTest
@testable import ZODLSwiftWalletSDK

final class TorGroupExpiryTests: XCTestCase {
    func testAGroupConnectionIsReplacedAfterItsLifetime() async throws {
        let runtimes = TorTestRuntimes()
        let clock = OSAllocatedUnfairLock(initialState: UInt64(1_000_000_000))
        let connects = OSAllocatedUnfairLock(initialState: 0)
        let freed = OSAllocatedUnfairLock(initialState: [Int]())
        var native = TorHTTPGetNative()
        native.isolateRuntime = { runtimes.clone($0) }
        native.freeRuntime = { runtimes.free($0) }
        native.connectLightwalletd = { _, _ in
            let number = connects.withLock { count -> Int in
                count += 1
                return count
            }
            return OpaquePointer(bitPattern: 100 + number)
        }
        native.freeLightwalletd = { pointer in
            if let pointer { freed.withLock { $0.append(Int(bitPattern: UnsafeRawPointer(pointer))) } }
        }
        let tor = TorClient(runtimePtr: runtimes.parent, torDir: FileManager.default.temporaryDirectory, httpGetNative: native)
        let connections = ServiceConnections(
            endpoint: LightWalletEndpoint(address: "lwd.example.com", port: 443, secure: true),
            tor: tor,
            now: { clock.withLock { $0 } }
        )

        _ = try await connections.connectToLightwalletd(.torInGroup("fetch-a"))
        _ = try await connections.connectToLightwalletd(.torInGroup("fetch-a"))
        XCTAssertEqual(connects.withLock { $0 }, 1, "a group reuses its connection")

        _ = try await connections.connectToLightwalletd(.torInGroup("fetch-b"))
        XCTAssertEqual(connects.withLock { $0 }, 2)

        clock.withLock { $0 += ServiceConnections.groupLifetimeNanoseconds }
        _ = try await connections.connectToLightwalletd(.torInGroup("fetch-a"))
        XCTAssertEqual(connects.withLock { $0 }, 3, "an expired group connects again")
        XCTAssertEqual(Set(freed.withLock { $0 }), [101, 102], "every expired group is closed, not only the one asked for")
        let groups = await connections.groups.count
        XCTAssertEqual(groups, 1)
        await connections.closeConnections()
    }
}
