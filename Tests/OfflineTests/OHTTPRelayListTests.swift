//
//  OHTTPRelayListTests.swift
//  OfflineTests
//
//  A network with several relays in front of its gateway: every post goes to a relay chosen for it, the key
//  configuration comes through the stable relay first and the others after it, a relay paused or failing is
//  passed over, and no request is ever sent twice.
//

import XCTest
@testable import ZODLSwiftWalletSDK

final class OHTTPRelayListTests: XCTestCase {
    override func tearDown() {
        OHTTPTestSupport.installExampleConfiguration()
        super.tearDown()
    }

    private final class Recorder: @unchecked Sendable {
        var gets: [String] = []
        var posts: [String] = []
    }

    private let request = OHTTPRequest(
        method: "POST",
        scheme: "https",
        authority: OHTTPTestSupport.testnetHost,
        path: "/cash.z.wallet.sdk.rpc.CompactTxStreamer/GetLatestBlock",
        headers: [],
        body: Data([0x00])
    )

    /// Installs the example configuration with the relays `a` and `b`, in that order, on testnet, and returns
    /// their hosts. Each test names its own relays, since the core's relay selector is process-wide.
    private func installRelays(_ name: String) throws -> (a: String, b: String) {
        let a = "relay-a.\(name).example"
        let b = "relay-b.\(name).example"
        try OHTTPEndpoints.configure(
            OHTTPConfiguration(
                mainnet: OHTTPTestSupport.exampleMainnet,
                testnet: OHTTPNetworkConfiguration(
                    gatewayHost: OHTTPTestSupport.exampleTestnet.gatewayHost,
                    relayURL: "https://\(a)/relay,https://\(b)/relay",
                    keysDNSName: OHTTPTestSupport.exampleTestnet.keysDNSName,
                    signingPublicKey: OHTTPTestSupport.exampleTestnet.signingPublicKey
                )
            )
        )
        return (a, b)
    }

    /// A transport on the testnet gateway and its stable relay, answering the key GET with `get` and each
    /// post with `post` (by relay host).
    private func makeTransport(
        recorder: Recorder,
        keyCache: OHTTPKeyCache = OHTTPKeyCache(),
        get: @escaping (String) throws -> Int = { _ in 200 },
        post: @escaping (String) throws -> Int
    ) throws -> OHTTPTransport {
        OHTTPTransport(
            gatewayHost: OHTTPTestSupport.testnetHost,
            relayURL: try OHTTPEndpoints.relayURL(for: OHTTPTestSupport.testnetHost),
            testKeyVerifier: OHTTPTestSupport.makeKeyVerifier(),
            keyCache: keyCache
        ) { request, _ in
            let host = request.url?.host ?? ""
            if request.httpMethod == "GET" {
                recorder.gets.append(host)
                let status = try get(host)
                return (OHTTPTestSupport.stubEnvelope, OHTTPTestSupport.response(for: request.url, status: status))
            }
            recorder.posts.append(host)
            return (Data(), OHTTPTestSupport.response(for: request.url, status: try post(host)))
        }
    }

    private func roundTrip(_ transport: OHTTPTransport) async {
        _ = try? await transport.roundTrip(request: request, timeoutMS: 5000)
    }

    func testTheStableRelayIsTheFirstOfTheList() throws {
        let (a, b) = try installRelays("stable")
        XCTAssertEqual(try OHTTPEndpoints.relayURL(for: OHTTPTestSupport.testnetHost), "https://\(a)/relay")
        XCTAssertEqual(OHTTPNative.relayURLs(for: OHTTPTestSupport.testnetHost), ["https://\(a)/relay", "https://\(b)/relay"])
        XCTAssertTrue(OHTTPEndpoints.isGateway(OHTTPTestSupport.testnetHost))
        XCTAssertEqual(OHTTPNative.relayURLs(for: OHTTPTestSupport.mainnetHost), [OHTTPTestSupport.exampleMainnet.relayURL])
        XCTAssertEqual(OHTTPNative.relayURLs(for: "unknown.example"), [])
    }

    func testEveryPostGoesToARelayChosenForItAndTheKeyComesThroughTheStableOne() async throws {
        let (a, b) = try installRelays("spread")
        let recorder = Recorder()
        // A 409 is the gateway's refusal, not the relay's failure: neither relay is held out.
        let transport = try makeTransport(recorder: recorder) { _ in 409 }

        for _ in 0..<60 {
            await roundTrip(transport)
        }

        XCTAssertEqual(recorder.posts.count, 60, "one post per request")
        XCTAssertEqual(Set(recorder.posts), [a, b], "both relays get a share")
        XCTAssertEqual(recorder.gets, [a], "the key configuration is fetched once, through the stable relay")
    }

    func testTheKeyIsFetchedThroughTheOtherRelaysBeforeDNS() async throws {
        let (a, b) = try installRelays("keyfetch")
        let recorder = Recorder()
        let transport = try makeTransport(recorder: recorder, get: { $0 == a ? 503 : 200 }) { _ in 409 }

        _ = try await transport.keyConfig()

        XCTAssertEqual(recorder.gets, [a, b], "the stable relay first, then the next one; no DoH query")
    }

    func testEveryRelayRateLimitingTheKeyFetchIsBackOffNotAReasonForDNS() async throws {
        let (a, b) = try installRelays("keylimit")
        let recorder = Recorder()
        let transport = try makeTransport(recorder: recorder, get: { _ in 429 }) { _ in 409 }

        do {
            _ = try await transport.keyConfig()
            XCTFail("every relay paused is an error")
        } catch OHTTPError.httpStatusError(let status, _) {
            XCTAssertEqual(status, 429)
        }
        XCTAssertEqual(recorder.gets, [a, b], "no DoH resolver is asked")
    }

    func testAPausedRelayHandsThePostToTheNextOneAndEveryRelayPausedSendsNothing() async throws {
        let (a, b) = try installRelays("paused")
        let recorder = Recorder()
        let transport = try makeTransport(recorder: recorder) { _ in 409 }
        await transport.noteRelayAnswer(status: 429, retryAfter: "60", relay: "https://\(b)/relay")

        for _ in 0..<20 {
            await roundTrip(transport)
        }
        XCTAssertEqual(recorder.posts, Array(repeating: a, count: 20), "nothing was sent to the paused relay")

        await transport.noteRelayAnswer(status: 429, retryAfter: "60", relay: "https://\(a)/relay")
        do {
            _ = try await transport.roundTrip(request: request, timeoutMS: 5000)
            XCTFail("every relay paused fails locally")
        } catch OHTTPError.httpStatusError(let status, _) {
            XCTAssertEqual(status, 429)
        }
        XCTAssertEqual(recorder.posts.count, 20, "with every relay paused nothing is posted")
    }

    func testAFailingRelayIsHeldOutOfTheChoiceAndNoRequestIsSentTwice() async throws {
        let (a, b) = try installRelays("failing")
        let recorder = Recorder()
        let transport = try makeTransport(recorder: recorder) { host in
            if host == b { throw URLError(.cannotConnectToHost) }
            return 409
        }

        var requests = 0
        while !recorder.posts.contains(b), requests < 200 {
            await roundTrip(transport)
            requests += 1
        }
        XCTAssertTrue(recorder.posts.contains(b), "the failing relay was drawn")
        XCTAssertEqual(recorder.posts.count, requests, "a request whose relay failed is not sent again")

        for _ in 0..<20 {
            await roundTrip(transport)
        }
        XCTAssertEqual(Array(recorder.posts.suffix(20)), Array(repeating: a, count: 20), "the failing relay is held out")
    }

    func testAnOuter503FailsTheRequestWithoutAResendAndHoldsTheRelayOut() async throws {
        let (a, b) = try installRelays("status")
        let recorder = Recorder()
        let transport = try makeTransport(recorder: recorder) { $0 == b ? 503 : 409 }

        var requests = 0
        while !recorder.posts.contains(b), requests < 200 {
            await roundTrip(transport)
            requests += 1
        }
        XCTAssertEqual(recorder.posts.count, requests, "an outer status is never followed by a resend")

        for _ in 0..<20 {
            await roundTrip(transport)
        }
        XCTAssertEqual(Array(recorder.posts.suffix(20)), Array(repeating: a, count: 20), "the relay that answered 503 is held out")
    }

    func testATransportOnARelayOfItsOwnKeepsIt() async throws {
        _ = try installRelays("own")
        let recorder = Recorder()
        let transport = OHTTPTestSupport.makeTransport { request, _ in
            if request.httpMethod == "GET" {
                return (OHTTPTestSupport.stubEnvelope, OHTTPTestSupport.response(for: request.url, status: 200))
            }
            recorder.posts.append(request.url?.host ?? "")
            return (Data(), OHTTPTestSupport.response(for: request.url, status: 409))
        }

        for _ in 0..<10 {
            await roundTrip(transport)
        }
        XCTAssertEqual(recorder.posts, Array(repeating: "testnet-operator-relay.example.invalid", count: 10))
    }
}
