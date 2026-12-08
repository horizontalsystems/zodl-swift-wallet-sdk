//
//  OHTTPRelayListTests.swift
//  OfflineTests
//
//  A network with several relays in front of its gateway: every post goes to a relay chosen for it, the key
//  configuration comes through the stable relay first and the others after it, a relay paused or failing is
//  passed over, and no request is ever sent twice.
//

import CryptoKit
import libzcashlc
import os
import XCTest
@testable import ZODLSwiftWalletSDK

final class OHTTPRelayListTests: XCTestCase {
    override func tearDown() {
        OHTTPTestSupport.installExampleConfiguration()
        super.tearDown()
    }

    private final class Recorder: @unchecked Sendable {
        var gets: [String] = []
        var getTimeouts: [TimeInterval] = []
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
        viaTor: Bool = false,
        get: @escaping (String) throws -> Int = { _ in 200 },
        post: @escaping (String) throws -> Int
    ) throws -> OHTTPTransport {
        try makeAnsweringTransport(recorder: recorder, keyCache: keyCache, viaTor: viaTor, get: get) { request in
            let host = request.url?.host ?? ""
            return (Data(), OHTTPTestSupport.response(for: request.url, status: try post(host)))
        }
    }

    /// As above, answering each post with what `answer` returns for it, and each streamed post with `stream`.
    private func makeAnsweringTransport(
        recorder: Recorder,
        keyCache: OHTTPKeyCache = OHTTPKeyCache(),
        keyVerifier: OHTTPTransport.KeyVerifier? = nil,
        viaTor: Bool = false,
        get: @escaping (String) throws -> Int = { _ in 200 },
        decoder: @escaping () -> OHTTPStreamDecoding = { PassThroughStreamDecoder() },
        stream: @escaping (String) throws -> OHTTPOuterStream = { _ in throw URLError(.badServerResponse) },
        answer: @escaping (URLRequest) async throws -> (Data, HTTPURLResponse)
    ) throws -> OHTTPTransport {
        OHTTPTransport(
            gatewayHost: OHTTPTestSupport.testnetHost,
            relayURL: try OHTTPEndpoints.relayURL(for: OHTTPTestSupport.testnetHost),
            testKeyVerifier: keyVerifier ?? OHTTPTestSupport.makeKeyVerifier(),
            viaTor: viaTor,
            keyCache: keyCache,
            streamSender: { request, _ in
                let host = request.url?.host ?? ""
                recorder.posts.append(host)
                return try stream(host)
            },
            streamDecoderFactory: { _ in decoder() },
            httpSender: { request, _ in
                let host = request.url?.host ?? ""
                if request.httpMethod == "GET" {
                    recorder.gets.append(host)
                    recorder.getTimeouts.append(request.timeoutInterval)
                    let status = try get(host)
                    return (OHTTPTestSupport.stubEnvelope, OHTTPTestSupport.response(for: request.url, status: status))
                }
                recorder.posts.append(host)
                return try await answer(request)
            }
        )
    }

    private func outer(status: Int = 200, chunks: [Data] = [Data("x".utf8)], failing: Error? = nil) -> OHTTPOuterStream {
        OHTTPOuterStream(
            status: status,
            contentType: "message/ohttp-chunked-res",
            retryAfter: nil,
            body: AsyncThrowingStream { continuation in
                chunks.forEach { continuation.yield($0) }
                continuation.finish(throwing: failing)
            }
        )
    }

    /// How many of `count` further posts go to `host`.
    private func share(of host: String, in count: Int, _ transport: OHTTPTransport, recorder: Recorder) async -> Int {
        let before = recorder.posts.count
        for _ in 0..<count {
            await roundTrip(transport)
        }
        return recorder.posts.dropFirst(before).filter { $0 == host }.count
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

    func testTheKeyFetchFollowsTheCoresOrderOfSources() async throws {
        let (a, b) = try installRelays("keyorder")
        let recorder = Recorder()
        let transport = try makeTransport(recorder: recorder, get: { $0 == b ? 503 : 200 }) { _ in 409 }

        // As the core's draw with version 2 relay weights on: another relay than the stable one first.
        try await OHTTPTransport.$keySourcesForTesting.withValue({ $0.reversed() }) {
            _ = try await transport.keyConfig()
        }

        XCTAssertEqual(recorder.gets, [b, a], "the order the core gives, not the list order")
    }

    func testAKeyFetchAsksAnotherRelayForTheRelayWeightsObjectAloneWhileOneIsDue() async throws {
        let (a, b) = try installRelays("keyweights")
        let recorder = Recorder()
        let transport = try makeTransport(recorder: recorder) { _ in 409 }
        let relays = ["https://\(a)/relay", "https://\(b)/relay"]

        // The core names the relays worth asking: the envelope gave no valid object and one is due.
        try await OHTTPTransport.$relayWeightsSourcesForTesting.withValue({ relays }) {
            try await OHTTPTransport.$relayWeightsTakerForTesting.withValue({ _ in true }) {
                _ = try await transport.keyConfig()
            }
        }

        XCTAssertEqual(recorder.gets, [a, b], "the key through the stable relay, then the object alone")
        XCTAssertLessThanOrEqual(recorder.getTimeouts.last ?? 99, 2, "asked briefly")
    }

    func testAKeyFetchWhoseEnvelopeGaveAValidRelayWeightsObjectAsksNoOtherRelay() async throws {
        let (a, b) = try installRelays("keysupplied")
        let recorder = Recorder()
        // The envelope itself decides, whatever the core would name: its key says the object was taken.
        let verifier: OHTTPTransport.KeyVerifier = { _, _ in
            OHTTPVerifiedKey(
                bytes: Data(repeating: 1, count: OHTTPVerifiedKey.byteCount),
                notAfter: UInt64.max,
                isTestnet: true,
                weightsSupplied: true
            )
        }
        let transport = try makeAnsweringTransport(recorder: recorder, keyVerifier: verifier) { request in
            (Data(), OHTTPTestSupport.response(for: request.url, status: 409))
        }

        try await OHTTPTransport.$relayWeightsSourcesForTesting.withValue({ ["https://\(a)/relay", "https://\(b)/relay"] }) {
            _ = try await transport.keyConfig()
        }

        XCTAssertEqual(recorder.gets, [a], "no relay is asked for the object alone")
    }

    func testNoRelayIsAskedForTheRelayWeightsObjectWhenNoneIsDue() async throws {
        let (a, _) = try installRelays("keynoweights")
        let recorder = Recorder()
        let transport = try makeTransport(recorder: recorder) { _ in 409 }

        try await OHTTPTransport.$relayWeightsSourcesForTesting.withValue({ [] }) {
            _ = try await transport.keyConfig()
        }

        XCTAssertEqual(recorder.gets, [a])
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

    // MARK: - A failing envelope state

    func testAFailureOfTheEnvelopeStateEndsTheKeyFetchAtItsFirstSource() async throws {
        let (a, _) = try installRelays("envelopestate")
        let recorder = Recorder()
        // The anti-rollback state refuses every source alike: only the app can repair it.
        let transport = try makeAnsweringTransport(
            recorder: recorder,
            keyVerifier: { _, _ in throw OHTTPError.envelopeStateError("version 2 envelope state: storage") },
            answer: { request in (Data(), OHTTPTestSupport.response(for: request.url, status: 409)) }
        )

        do {
            _ = try await transport.keyConfig()
            XCTFail("A key without its state stored")
        } catch OHTTPError.envelopeStateError {
            // The state's failure reaches the caller as it is.
        }

        XCTAssertEqual(recorder.gets, [a], "no other relay and no resolver is asked")
    }

    func testTheCoresStateFailureIsItsOwnError() {
        guard case .envelopeStateError = OHTTPError.native("version 2 envelope state: storage") else {
            return XCTFail("Expected the envelope state error")
        }
        XCTAssertTrue(OHTTPError.envelopeStateError("x").endsTheKeyFetch)
        XCTAssertFalse(OHTTPError.keyConfigError("x").endsTheKeyFetch)
    }

    // MARK: - The key-fetch time of a list

    func testTheRelaysOfAListShareTheKeyFetchTime() async throws {
        let (a, _) = try installRelays("keytime")
        let recorder = Recorder()
        let transport = try makeTransport(recorder: recorder, get: { $0 == a ? 503 : 200 }) { _ in 409 }

        _ = try await transport.keyConfig()

        XCTAssertEqual(recorder.getTimeouts.count, 2)
        XCTAssertEqual(recorder.getTimeouts[0], 7.5, accuracy: 0.01, "the stable relay gets half of the 15 s")
        XCTAssertEqual(recorder.getTimeouts[1], 15, accuracy: 2, "the last relay gets what is left")
        XCTAssertLessThanOrEqual(recorder.getTimeouts[1], 15)
    }

    func testASingleRelayKeepsTheWholeKeyFetchTime() async throws {
        let recorder = Recorder()
        OHTTPTestSupport.installExampleConfiguration()
        let transport = try makeTransport(recorder: recorder) { _ in 409 }

        _ = try await transport.keyConfig()

        XCTAssertEqual(recorder.getTimeouts, [15])
    }

    func testTheStableRelaysShareOfTheKeyFetchTime() {
        XCTAssertEqual(OHTTPTransport.stableRelayKeyFetchTimeoutMS(of: 15000), 7500)
        XCTAssertEqual(OHTTPTransport.stableRelayKeyFetchTimeoutMS(of: 30000), 10000, "at most 10 s")
        XCTAssertEqual(OHTTPTransport.stableRelayKeyFetchTimeoutMS(of: 4000), 3000, "at least 3 s")
        XCTAssertEqual(OHTTPTransport.stableRelayKeyFetchTimeoutMS(of: 2000), 2000, "never more than there is")
    }

    // MARK: - The key a refusal drops

    func testARefusalOfAnOldKeyLeavesANewerCachedKeyInPlace() async throws {
        OHTTPTestSupport.installExampleConfiguration()
        let recorder = Recorder()
        let cache = OHTTPKeyCache()
        let relay = try OHTTPEndpoints.relayURL(for: OHTTPTestSupport.testnetHost)
        let cacheKey = OHTTPTransport.keyCacheKey(relayURL: relay, gatewayHost: OHTTPTestSupport.testnetHost, viaTor: false)
        let newer = try OHTTPTestSupport.makeKeyVerifier()(Data(), Date())
        let transport = try makeAnsweringTransport(recorder: recorder, keyCache: cache) { request in
            // Another request fetched a newer key while this one, sealed to the old key, was under way.
            await cache.store(newer, for: cacheKey)
            return (Data(), OHTTPTestSupport.response(for: request.url, status: 400))
        }

        await roundTrip(transport)
        XCTAssertEqual(recorder.gets.count, 1)

        let kept = try await transport.keyConfig()
        XCTAssertEqual(kept, newer, "the refusal of the old key does not throw the newer one away")
        XCTAssertEqual(recorder.gets.count, 1, "no fetch: the newer key is still cached")
    }

    func testAnOuter400Or422WhoseBodyBreaksOffStillDropsTheKey() async throws {
        OHTTPTestSupport.installExampleConfiguration()
        for status in [400, 422] {
            for streamed in [false, true] {
                let recorder = Recorder()
                let transport = try makeAnsweringTransport(
                    recorder: recorder,
                    stream: { [self] _ in outer(status: status, chunks: [], failing: URLError(.networkConnectionLost)) },
                    answer: { _ in
                        // The sender saw the head, then lost the body.
                        OHTTPHealthTraffic.current?.outerResponse(status: status, retryAfter: nil)
                        throw URLError(.networkConnectionLost)
                    }
                )
                for expectedFetches in 1...2 {
                    do {
                        if streamed {
                            _ = try await transport.stream(request: request, timeoutMS: 5000)
                        } else {
                            _ = try await transport.roundTrip(request: request, timeoutMS: 5000)
                        }
                        XCTFail("status \(status) must fail")
                    } catch {
                        XCTAssertEqual((error as? URLError)?.code, .networkConnectionLost, "status \(status), streamed \(streamed)")
                    }
                    XCTAssertEqual(recorder.gets.count, expectedFetches, "status \(status), streamed \(streamed): the key was dropped")
                    XCTAssertEqual(recorder.posts.count, expectedFetches, "status \(status), streamed \(streamed): never sent again")
                }
            }
        }
    }

    // MARK: - The reports

    @available(iOS 17, macOS 14, *)
    func testABufferedSealedSuccessIsReportedAndEndsAHold() async throws {
        let (a, b) = try installRelays("success")
        let recorder = Recorder()
        let cache = OHTTPKeyCache()
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let key = OHTTPVerifiedKey(bytes: Data([7]) + privateKey.publicKey.rawRepresentation, notAfter: UInt64.max, isTestnet: true)
        let transport = try makeAnsweringTransport(recorder: recorder, keyCache: cache, keyVerifier: { _, _ in key }) { request in
            let body = try OHTTPTestSupport.peerAnswer(to: request.httpBody ?? Data(), privateKey: privateKey, status: "0", trailer: "0", complete: true)
            return (body, OHTTPTestSupport.response(for: request.url, status: 200, headers: ["Content-Type": "message/ohttp-chunked-res"]))
        }
        _ = OHTTPNative.chooseRelayURL(for: OHTTPTestSupport.testnetHost)
        OHTTPNative.noteRelayFailure("https://\(b)/relay", sentAt: OHTTPNative.relayClockNow())
        // The selector passes the held relay over; the pause of the other one hands the post to it all the same.
        await transport.noteRelayAnswer(status: 429, retryAfter: "60", relay: "https://\(a)/relay")

        let response = try await transport.roundTrip(request: request, timeoutMS: 5000)
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(recorder.posts, [b])

        // Without the pause, the relay whose hold the success ended is chosen again.
        let unpaused = try makeTransport(recorder: recorder) { _ in 409 }
        let posts = await share(of: b, in: 60, unpaused, recorder: recorder)
        XCTAssertGreaterThan(posts, 0, "the success ended the hold")
    }

    func testAStreamedAnswerReportsSuccessAtItsEndAndFailureWhenItBreaksOff() async throws {
        let (a, b) = try installRelays("streamed")
        let recorder = Recorder()
        var breaksOff = false
        let transport = try makeAnsweringTransport(
            recorder: recorder,
            stream: { [self] host in
                breaksOff && host == b ? outer(failing: URLError(.networkConnectionLost)) : outer()
            },
            answer: { request in (Data(), OHTTPTestSupport.response(for: request.url, status: 409)) }
        )
        _ = OHTTPNative.chooseRelayURL(for: OHTTPTestSupport.testnetHost)
        OHTTPNative.noteRelayFailure("https://\(b)/relay", sentAt: OHTTPNative.relayClockNow())
        await transport.noteRelayAnswer(status: 429, retryAfter: "1", relay: "https://\(a)/relay")

        // Held out, then reached through the hand-over: the answer read to its end ends the hold.
        let streamed = try await transport.stream(request: request, timeoutMS: 5000)
        for try await _ in streamed.body {}
        XCTAssertEqual(recorder.posts, [b])
        try await Task.sleep(nanoseconds: 1_200_000_000)
        let afterSuccess = await share(of: b, in: 60, transport, recorder: recorder)
        XCTAssertGreaterThan(afterSuccess, 0, "the completed answer ended the hold")

        // An answer through it that breaks off holds it out again.
        breaksOff = true
        var viaB = false
        for _ in 0..<200 where !viaB {
            let before = recorder.posts.count
            let streamed = try await transport.stream(request: request, timeoutMS: 5000)
            viaB = recorder.posts[before] == b
            do {
                for try await _ in streamed.body {}
                XCTAssertFalse(viaB, "the answer through the failing relay breaks off")
            } catch {
                XCTAssertTrue(viaB)
            }
        }
        XCTAssertTrue(viaB, "the relay was drawn")
        let afterFailure = await share(of: b, in: 30, transport, recorder: recorder)
        XCTAssertEqual(afterFailure, 0, "the broken answer holds the relay out")
    }

    func testAShortTimeoutAndASizeLimitReportNothing() async throws {
        let (_, b) = try installRelays("silent")
        for (failure, timeoutMS) in [(URLError(.timedOut) as Error, 2000), (OHTTPError.responseTooLarge("too large") as Error, 30000)] {
            let recorder = Recorder()
            let transport = try makeAnsweringTransport(recorder: recorder) { request in
                if request.url?.host == b { throw failure }
                return (Data(), OHTTPTestSupport.response(for: request.url, status: 409))
            }
            var viaB = 0
            for _ in 0..<80 {
                _ = try? await transport.roundTrip(request: request, timeoutMS: timeoutMS)
                viaB = recorder.posts.filter { $0 == b }.count
            }
            XCTAssertGreaterThan(viaB, 1, "\(failure): the relay stays in the choice")
        }
    }

    func testATimeoutOfAFullWaitIsReported() {
        XCTAssertTrue(OHTTPRelayAttempt.isRelayFailure(URLError(.timedOut), timeout: 5))
        XCTAssertFalse(OHTTPRelayAttempt.isRelayFailure(URLError(.timedOut), timeout: 4.9))
        XCTAssertFalse(OHTTPRelayAttempt.isRelayFailure(URLError(.cancelled), timeout: 30))
        XCTAssertFalse(OHTTPRelayAttempt.isRelayFailure(CancellationError(), timeout: 30))
        XCTAssertFalse(OHTTPRelayAttempt.isRelayFailure(OHTTPError.responseTooLarge("x"), timeout: 30))
        XCTAssertTrue(OHTTPRelayAttempt.isRelayFailure(URLError(.cannotConnectToHost), timeout: 1))
    }

    /// The caller's own exchange deadline says nothing about the relay, whatever the wait it was given; a
    /// `transportError` of the same text from any other path is the relay's failure.
    func testTheCallersExchangeDeadlineIsNotTheRelaysFailure() {
        let error = OHTTPError.transportError("Exchange deadline exceeded (3s)")
        XCTAssertFalse(OHTTPRelayAttempt.isRelayFailure(error, timeout: 1, callerDeadline: true))
        XCTAssertFalse(OHTTPRelayAttempt.isRelayFailure(error, timeout: 100, callerDeadline: true))
        XCTAssertTrue(OHTTPRelayAttempt.isRelayFailure(error, timeout: 100), "the same text from another path counts")
        XCTAssertTrue(OHTTPRelayAttempt.isRelayFailure(OHTTPError.transportError("closed"), timeout: 100))
    }

    /// The deadline of `boundedDataWithDeadline` marks the post in progress, which then reports nothing, while
    /// the sender's error is the `transportError` it always was.
    func testAPostCutOffByTheCallersDeadlineReportsNothingAndKeepsItsError() async throws {
        _ = try installRelays("caller-deadline")
        let relay = OHTTPRelayPost(url: "https://relay-a.caller-deadline.example/relay", reports: true)
        let attempt = OHTTPRelayAttempt(relay: relay, sentAt: OHTTPNative.relayClockNow(), timeout: 100)
        let reports = Reports()
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [HangingURLProtocol.self]
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        var thrown: Error?
        await OHTTPTransport.$onRelayReportForTesting.withValue({ reports.add($0, $1, $2) }) {
            do {
                _ = try await attempt.post(URLRequest(url: URL(string: relay.url)!), maxBytes: 1024) { request, maxBytes in
                    let (data, response) = try await OHTTPTransport.boundedDataWithDeadline(
                        for: request, maxBytes: maxBytes, session: session, deadlineSeconds: 0.05
                    )
                    return (data, response as! HTTPURLResponse)
                }
                XCTFail("the deadline must end the post")
            } catch {
                thrown = error
            }
        }
        guard case .transportError = thrown as? OHTTPError else { return XCTFail("the transportError remains: \(String(describing: thrown))") }
        XCTAssertTrue(reports.all.isEmpty, "the caller's deadline is not reported against the relay")
    }

    /// A 429 seen over Tor pauses the relay for Tor only: the core keys its pause by the bare relay URL, which
    /// the clearnet paths share.
    func testARateLimitOverTorDoesNotPauseTheRelayForClearnet() async throws {
        let (a, b) = try installRelays("tor-pause")
        let recorder = Recorder()
        let tor = try makeTransport(recorder: recorder, viaTor: true) { _ in 409 }
        await tor.noteRelayAnswer(status: 429, retryAfter: "60", relay: "https://\(a)/relay")
        await tor.noteRelayAnswer(status: 429, retryAfter: "60", relay: "https://\(b)/relay")

        let clearnet = try makeTransport(recorder: recorder) { _ in 409 }
        let posts = await share(of: a, in: 60, clearnet, recorder: recorder)
        XCTAssertGreaterThan(posts, 0, "the pause seen over Tor does not reach the clearnet choice")
    }

    /// The native sender over Tor reports its deadline, a size limit and a local configuration failure by kind.
    func testANativeDeadlineFollowsTheSameRuleAsATimeout() {
        func native(_ kind: UInt32) -> Error {
            OHTTPNativeHTTPFailure(FfiTorHttpOutcome(kind: kind, http_status: 0, retry_not_before_ns: 0))
        }
        XCTAssertFalse(OHTTPRelayAttempt.isRelayFailure(native(1), timeout: 2), "a short deadline is the caller's")
        XCTAssertTrue(OHTTPRelayAttempt.isRelayFailure(native(1), timeout: 5))
        XCTAssertTrue(OHTTPRelayAttempt.isRelayFailure(native(2), timeout: 2), "a transport failure is the relay's")
        XCTAssertFalse(OHTTPRelayAttempt.isRelayFailure(native(3), timeout: 30), "a configuration failure is local")
        XCTAssertFalse(OHTTPRelayAttempt.isRelayFailure(native(4), timeout: 30), "a size limit is not reported")
    }

    func testANativeDeadlineUnderFiveSecondsReportsNothing() async throws {
        let (_, b) = try installRelays("deadline")
        let recorder = Recorder()
        let transport = try makeAnsweringTransport(recorder: recorder) { request in
            if request.url?.host == b {
                throw OHTTPNativeHTTPFailure(FfiTorHttpOutcome(kind: 1, http_status: 0, retry_not_before_ns: 0))
            }
            return (Data(), OHTTPTestSupport.response(for: request.url, status: 409))
        }
        for _ in 0..<80 {
            _ = try? await transport.roundTrip(request: request, timeoutMS: 2000)
        }
        XCTAssertGreaterThan(recorder.posts.filter { $0 == b }.count, 1, "the relay stays in the choice")
    }

    func testAPausedRelayHandsThePostOnInListOrderAfterIt() async throws {
        let name = "order"
        let hosts = ["a", "b", "c"].map { "relay-\($0).\(name).example" }
        try OHTTPEndpoints.configure(
            OHTTPConfiguration(
                mainnet: OHTTPTestSupport.exampleMainnet,
                testnet: OHTTPNetworkConfiguration(
                    gatewayHost: OHTTPTestSupport.exampleTestnet.gatewayHost,
                    relayURL: hosts.map { "https://\($0)/relay" }.joined(separator: ","),
                    keysDNSName: OHTTPTestSupport.exampleTestnet.keysDNSName,
                    signingPublicKey: OHTTPTestSupport.exampleTestnet.signingPublicKey
                )
            )
        )
        let recorder = Recorder()
        let transport = try makeTransport(recorder: recorder) { _ in 409 }
        // Only the last relay is unpaused: a post drawn for either of the others ends there.
        await transport.noteRelayAnswer(status: 429, retryAfter: "60", relay: "https://\(hosts[0])/relay")
        await transport.noteRelayAnswer(status: 429, retryAfter: "60", relay: "https://\(hosts[1])/relay")
        for _ in 0..<20 {
            await roundTrip(transport)
        }
        XCTAssertEqual(recorder.posts, Array(repeating: hosts[2], count: 20))

        // Only the middle relay paused: its posts go to the one after it, never back to the first.
        let other = Recorder()
        let second = try makeTransport(recorder: other) { _ in 409 }
        await second.noteRelayAnswer(status: 429, retryAfter: "60", relay: "https://\(hosts[1])/relay")
        for _ in 0..<300 {
            await roundTrip(second)
        }
        let first = other.posts.filter { $0 == hosts[0] }.count
        let last = other.posts.filter { $0 == hosts[2] }.count
        XCTAssertEqual(first + last, 300, "nothing goes to the paused relay")
        XCTAssertGreaterThan(last, first, "the paused relay's share goes to the relay after it")
    }

    // MARK: - The choice is asked for only for a post that is sent

    /// A choice may make its request the probe of a relay whose hold just ended: one asked for a request that is
    /// then not sent leaves that probe out. No budget left: the selector is never asked.
    func testNoBudgetNoRelayChosen() async throws {
        _ = try installRelays("nobudget")
        let recorder = Recorder()
        let transport = try makeTransport(recorder: recorder) { _ in 409 }
        // The key is cached first, so that only the post would need the budget.
        await roundTrip(transport)
        let choices = OSAllocatedUnfairLock(initialState: 0)
        let clock = OSAllocatedUnfairLock(initialState: UInt64(1_000_000_000))
        try await OHTTPTransport.$onRelayChoiceForTesting.withValue({ choices.withLock { $0 += 1 } }) {
            try await SubmissionBudget.$monotonicNow.withValue({ clock.withLock { $0 } }) {
                let budget = try SubmissionBudget(milliseconds: 10)
                clock.withLock { $0 += 1_000_000_000 }
                await SubmissionBudget.$current.withValue(budget) {
                    do {
                        _ = try await transport.relayForPost()
                        XCTFail("a spent budget fails before any choice")
                    } catch {
                        XCTAssertEqual((error as? URLError)?.code, .timedOut)
                    }
                    do {
                        _ = try await transport.roundTrip(request: request, timeoutMS: 5000)
                        XCTFail("a spent budget fails the request")
                    } catch {}
                }
            }
            XCTAssertEqual(choices.withLock { $0 }, 0, "no relay was chosen for a request that was not sent")
            XCTAssertEqual(recorder.posts.count, 1, "nothing was posted")

            // With time left, the selector is asked once per post.
            await roundTrip(transport)
            XCTAssertEqual(choices.withLock { $0 }, 1)
        }
    }

    func testEveryRelayPausedFailsLocallyWithoutAChoice() async throws {
        let (a, b) = try installRelays("allpaused")
        let recorder = Recorder()
        let transport = try makeTransport(recorder: recorder) { _ in 409 }
        await roundTrip(transport)
        await transport.noteRelayAnswer(status: 429, retryAfter: "60", relay: "https://\(a)/relay")
        await transport.noteRelayAnswer(status: 429, retryAfter: "60", relay: "https://\(b)/relay")
        let choices = OSAllocatedUnfairLock(initialState: 0)
        await OHTTPTransport.$onRelayChoiceForTesting.withValue({ choices.withLock { $0 += 1 } }) {
            do {
                _ = try await transport.roundTrip(request: request, timeoutMS: 5000)
                XCTFail("every relay paused fails locally")
            } catch OHTTPError.httpStatusError(let status, _) {
                XCTAssertEqual(status, 429)
            } catch {
                XCTFail("expected the local 429, got \(error)")
            }
        }
        XCTAssertEqual(choices.withLock { $0 }, 0, "refused before sending: the selector is not asked")
        XCTAssertEqual(recorder.posts.count, 1)
    }

    // MARK: - The pause reaches the core

    func testThePauseReachesTheCore() async throws {
        let (a, b) = try installRelays("corepause")
        let transport = try makeTransport(recorder: Recorder()) { _ in 409 }
        await transport.noteRelayAnswer(status: 429, retryAfter: "60", relay: "https://\(b)/relay")

        // The core's own choice, which knows only what the SDK told it, passes the paused relay over.
        for _ in 0..<64 {
            XCTAssertEqual(OHTTPNative.chooseRelayURL(for: OHTTPTestSupport.testnetHost), "https://\(a)/relay")
        }
        // And the choice the transport makes excludes it.
        for _ in 0..<32 {
            let post = try await transport.relayForPost()
            XCTAssertEqual(post.url, "https://\(a)/relay")
        }
    }

    func testAnExcludedRelayIsNeverChosen() throws {
        let (a, b) = try installRelays("excluded")
        for _ in 0..<64 {
            XCTAssertEqual(
                OHTTPNative.chooseRelay(for: OHTTPTestSupport.testnetHost, excluding: ["https://\(b)/relay"])?.url,
                "https://\(a)/relay"
            )
        }
        XCTAssertNil(OHTTPNative.chooseRelay(for: OHTTPTestSupport.testnetHost, excluding: ["https://\(a)/relay", "https://\(b)/relay"]))
    }

    func testTheStatusesARelayAnswered() {
        for status in [400, 409, 413, 415, 422, 426] {
            XCTAssertTrue(OHTTPNative.relayStatusAnswered(status), "\(status)")
            XCTAssertFalse(OHTTPNative.relayStatusFailsOver(status), "\(status)")
        }
        XCTAssertFalse(OHTTPNative.relayStatusAnswered(503))
        XCTAssertFalse(OHTTPNative.relayStatusAnswered(70_000))
    }

    // MARK: - The probe token travels with the post

    private final class Reports: @unchecked Sendable {
        private let lock = NSLock()
        private var values: [(OHTTPRelayReport, String, UInt64)] = []
        func add(_ report: OHTTPRelayReport, _ url: String, _ probe: UInt64) { lock.withLock { values.append((report, url, probe)) } }
        var all: [(OHTTPRelayReport, String, UInt64)] { lock.withLock { values } }
    }

    /// The token a choice hands out is the one its post's report carries, unchanged, whatever the outcome.
    func testTheProbeTokenOfAChoiceReachesItsReportUnchanged() async throws {
        let (a, b) = try installRelays("token")
        let token: UInt64 = 0x8000_0000_dead_beef
        for (answer, expected) in [(200, OHTTPRelayReport.failure), (409, .answered), (503, .failure)] {
            let recorder = Recorder()
            let reports = Reports()
            let transport = try makeTransport(recorder: recorder) { _ in answer }
            await OHTTPTransport.$relayChoiceForTesting.withValue({ _ in ("https://\(b)/relay", token) }) {
                await OHTTPTransport.$onRelayReportForTesting.withValue({ reports.add($0, $1, $2) }) {
                    await roundTrip(transport)
                }
            }
            XCTAssertEqual(recorder.posts, [b], "status \(answer)")
            XCTAssertEqual(reports.all.map { $0.0 }, [expected], "status \(answer)")
            XCTAssertEqual(reports.all.map { $0.1 }, ["https://\(b)/relay"])
            XCTAssertEqual(reports.all.map { $0.2 }, [token], "status \(answer): the token comes back as it was given")
        }
        _ = a
    }

    /// A choice that is no probe gives NONE (0), and its report carries NONE.
    func testANoneProbeChoiceReportsNone() async throws {
        let (a, b) = try installRelays("nonetoken")
        // No relay is held, so the core's choice is no probe.
        for _ in 0..<16 {
            let choice = try XCTUnwrap(OHTTPNative.chooseRelay(for: OHTTPTestSupport.testnetHost, excluding: []))
            XCTAssertTrue([a, b].map { "https://\($0)/relay" }.contains(choice.url))
            XCTAssertEqual(choice.probe, 0)
        }
        let reports = Reports()
        let transport = try makeTransport(recorder: Recorder()) { _ in 503 }
        await OHTTPTransport.$onRelayReportForTesting.withValue({ reports.add($0, $1, $2) }) {
            for _ in 0..<4 {
                await roundTrip(transport)
            }
        }
        XCTAssertFalse(reports.all.isEmpty)
        XCTAssertTrue(reports.all.allSatisfy { $0.2 == 0 }, "every report of a NONE choice carries NONE")
    }

    /// A post that succeeds reports a success carrying the token its choice gave.
    @available(iOS 17, macOS 14, *)
    func testASuccessCarriesTheProbeTokenOfItsChoice() async throws {
        let (_, b) = try installRelays("successtoken")
        let token: UInt64 = 0x8000_0000_dead_beef
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let key = OHTTPVerifiedKey(bytes: Data([7]) + privateKey.publicKey.rawRepresentation, notAfter: UInt64.max, isTestnet: true)
        let recorder = Recorder()
        let reports = Reports()
        let transport = try makeAnsweringTransport(recorder: recorder, keyVerifier: { _, _ in key }) { request in
            let body = try OHTTPTestSupport.peerAnswer(to: request.httpBody ?? Data(), privateKey: privateKey, status: "0", trailer: "0", complete: true)
            return (body, OHTTPTestSupport.response(for: request.url, status: 200, headers: ["Content-Type": "message/ohttp-chunked-res"]))
        }
        let response = try await OHTTPTransport.$relayChoiceForTesting.withValue({ _ in ("https://\(b)/relay", token) }) {
            try await OHTTPTransport.$onRelayReportForTesting.withValue({ reports.add($0, $1, $2) }) {
                try await transport.roundTrip(request: request, timeoutMS: 5000)
            }
        }
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(recorder.posts, [b])
        XCTAssertEqual(reports.all.map { $0.0 }, [.success])
        XCTAssertEqual(reports.all.map { $0.1 }, ["https://\(b)/relay"])
        XCTAssertEqual(reports.all.map { $0.2 }, [token], "the success carries the token as it was given")
    }

    private final class HangingURLProtocol: URLProtocol {
        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
        override func startLoading() {}
        override func stopLoading() {}
    }
}
