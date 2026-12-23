//
//  TorHTTPDeadlineTests.swift
//  ZODLSwiftWalletSDK
//
//  The default deadline of an HTTP request over Tor.
//

import Foundation
import os
import XCTest
@testable import ZODLSwiftWalletSDK

final class TorHTTPDeadlineTests: XCTestCase {
    func testAnHTTPRequestEndsWithinItsTimeoutInterval() throws {
        let url = try XCTUnwrap(URL(string: "https://example.com"))
        XCTAssertEqual(TorClient.totalTimeoutMilliseconds(of: URLRequest(url: url)), 60_000, "URLRequest's default")
        XCTAssertEqual(TorClient.totalTimeoutMilliseconds(of: URLRequest(url: url, timeoutInterval: 2.5)), 2_500)
        XCTAssertEqual(TorClient.totalTimeoutMilliseconds(of: URLRequest(url: url, timeoutInterval: 0.0001)), 1)
        var unset = URLRequest(url: url)
        unset.timeoutInterval = 0
        XCTAssertEqual(TorClient.totalTimeoutMilliseconds(of: unset), TorClient.defaultTimeoutMilliseconds)
        unset.timeoutInterval = .infinity
        XCTAssertEqual(TorClient.totalTimeoutMilliseconds(of: unset), TorClient.defaultTimeoutMilliseconds)
        XCTAssertEqual(TorClient.totalTimeoutMilliseconds(of: URLRequest(url: url, timeoutInterval: 1e9)), 86_400_000)
    }
}
