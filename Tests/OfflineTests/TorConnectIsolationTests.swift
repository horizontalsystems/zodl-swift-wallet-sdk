//
//  TorConnectIsolationTests.swift
//  ZODLSwiftWalletSDK
//
//  A lightwalletd connect over Tor holds no client while it connects.
//

import Foundation
import os
import XCTest
@testable import ZODLSwiftWalletSDK

final class TorConnectIsolationTests: XCTestCase {
    /// A connect runs off the client, on an isolated runtime of its own: while one is stuck, the client still
    /// isolates for its other callers, and the connect frees its runtime when it ends.
    func testAStuckConnectDoesNotHoldTheClient() async throws {
        let runtimes = TorTestRuntimes()
        let entered = expectation(description: "the native connect started")
        let release = DispatchSemaphore(value: 0)
        let connectedOn = OSAllocatedUnfairLock<Int?>(initialState: nil)
        var native = TorHTTPGetNative()
        native.isolateRuntime = { runtimes.clone($0) }
        native.freeRuntime = { runtimes.free($0) }
        native.connectLightwalletd = { pointer, _ in
            connectedOn.withLock { $0 = Int(bitPattern: pointer) }
            entered.fulfill()
            release.wait()
            return OpaquePointer(bitPattern: 7)
        }
        native.freeLightwalletd = { _ in }
        let tor = TorClient(runtimePtr: runtimes.parent, torDir: FileManager.default.temporaryDirectory, httpGetNative: native)

        let connect = Task {
            // The connection is dropped at once: only the native ownership is under test.
            _ = try await tor.connectToLightwalletd(endpoint: "https://lwd.example.com:443")
        }
        await fulfillment(of: [entered], timeout: 5)
        let connectRuntime = OpaquePointer(bitPattern: try XCTUnwrap(connectedOn.withLock { $0 }))
        XCTAssertNotEqual(connectRuntime, runtimes.parent, "the connect rides an isolated runtime, not the client's own")

        // The client answers while the connect is stuck.
        let isolated = try await tor.isolatedClient()
        withExtendedLifetime(isolated) {}

        release.signal()
        try await connect.value
        XCTAssertFalse(runtimes.isAlive(connectRuntime), "the connect frees its runtime")
        XCTAssertTrue(runtimes.isAlive(runtimes.parent))
    }

    func testAFailedConnectFreesItsRuntime() async throws {
        let runtimes = TorTestRuntimes()
        let connectedOn = OSAllocatedUnfairLock<Int?>(initialState: nil)
        var native = TorHTTPGetNative()
        native.isolateRuntime = { runtimes.clone($0) }
        native.freeRuntime = { runtimes.free($0) }
        native.connectLightwalletd = { pointer, _ in
            connectedOn.withLock { $0 = Int(bitPattern: pointer) }
            return nil
        }
        let tor = TorClient(runtimePtr: runtimes.parent, torDir: FileManager.default.temporaryDirectory, httpGetNative: native)
        do {
            _ = try await tor.connectToLightwalletd(endpoint: "https://lwd.example.com:443")
            XCTFail("a failed connect returns no connection")
        } catch {
            XCTAssertEqual((error as? ZcashError)?.code, .rustTorConnectToLightwalletd)
        }
        let connectRuntime = OpaquePointer(bitPattern: try XCTUnwrap(connectedOn.withLock { $0 }))
        XCTAssertFalse(runtimes.isAlive(connectRuntime))
    }
}
