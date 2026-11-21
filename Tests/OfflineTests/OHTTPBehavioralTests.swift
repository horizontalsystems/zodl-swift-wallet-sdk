//
//  OHTTPBehavioralTests.swift
//  OfflineTests
//
//  F-09: Behavioral tests replacing grep-based tests. Uses a protocol-injected sender to verify OHTTP
//  transport behavior without reading source files.
//
//  Tests:
//  - No retry of a 409 (replay cache) or of any status that is not a key problem
//  - 400 and 422 are never sent again: the cached key configuration is dropped and the next request fetches it
//  - Every request is sealed afresh
//
//  The signed-config validation tests are in OHTTPSignedConfigTests, against the native verifier.
//

import XCTest
@testable import ZODLSwiftWalletSDK

final class OHTTPBehavioralTests: XCTestCase {
    override func setUp() {
        super.setUp()
        OHTTPTestSupport.installExampleConfiguration()
    }

    /// Counts the key fetches and the relay posts a transport makes, answering each post from `answer`.
    private final class Counters: @unchecked Sendable {
        var keyFetches = 0
        var posts = 0
        var postBodies: [Data] = []
    }

    private func makeTransport(
        counters: Counters,
        answer: @escaping (_ attempt: Int, _ request: URLRequest) throws -> (Data, Int)
    ) -> OHTTPTransport {
        OHTTPTestSupport.makeTransport { request, _ in
            let url = request.url?.absoluteString ?? ""
            if url.hasSuffix("/ohttp-configs/signed") {
                counters.keyFetches += 1
                return (OHTTPTestSupport.stubEnvelope, OHTTPTestSupport.response(for: request.url, status: 200))
            }
            counters.posts += 1
            counters.postBodies.append(request.httpBody ?? Data())
            let (body, status) = try answer(counters.posts, request)
            return (body, OHTTPTestSupport.response(for: request.url, status: status))
        }
    }

    private let testRequest = OHTTPRequest(
        method: "POST",
        scheme: "https",
        authority: "gateway.test.zodl.com",
        path: "/submit",
        headers: [],
        body: Data([0x01, 0x02, 0x03])
    )

    private func statusError(from transport: OHTTPTransport) async -> (code: Int, message: String)? {
        do {
            _ = try await transport.roundTrip(request: testRequest, timeoutMS: 5000)
            return nil
        } catch OHTTPError.httpStatusError(let code, let message) {
            return (code, message)
        } catch {
            return nil
        }
    }

    // MARK: - 409 Replay Cache (No Retry After Send)

    /// Tests that OHTTP transport does NOT retry when gateway returns 409 (duplicate nonce).
    /// Every attempt is sealed afresh, so a 409 is not a key problem: it is final, and the transport
    /// must fail immediately without retry.
    func testNoRetryOn409ReplayCache() async throws {
        let counters = Counters()
        let transport = makeTransport(counters: counters) { _, _ in (Data(), 409) }

        let failure = await statusError(from: transport)

        XCTAssertEqual(failure?.code, 409, "Expected 409 Conflict")
        XCTAssertEqual(counters.posts, 1, "409 should not trigger retry")
        XCTAssertEqual(counters.keyFetches, 1, "409 should not refetch the key configuration")
    }

    // MARK: - Freshness refusal (inner 400, one retry)

    private func inner(_ status: Int, _ headers: [(String, String)]) -> OHTTPResponse {
        OHTTPResponse(status: status, headers: headers, body: Data(), trailers: [])
    }

    private var freshnessRefusal: OHTTPResponse {
        inner(400, [("content-type", "text/plain"), ("Ohttp-Freshness", "rejected"), ("ohttp-server-time", "1800000000")])
    }

    func testTheFreshnessRefusalIsRecognised() {
        XCTAssertTrue(freshnessRefusal.isFreshnessRefusal)
        XCTAssertFalse(inner(400, [("content-type", "text/plain")]).isFreshnessRefusal)
        XCTAssertFalse(inner(200, [("ohttp-freshness", "rejected")]).isFreshnessRefusal)
    }

    func testAFreshnessRefusalIsSentOnceMoreAndOnlyOnce() async throws {
        let ok = inner(200, [("content-type", "application/grpc")])
        for (answers, expectedCalls, expectRefusal) in [
            ([ok], 1, false),
            ([freshnessRefusal, ok], 2, false),
            ([freshnessRefusal, freshnessRefusal, ok], 2, true)
        ] {
            var calls = 0
            let response = try await OHTTPTransport.withFreshnessRetry {
                defer { calls += 1 }
                return answers[calls]
            }
            XCTAssertEqual(calls, expectedCalls)
            XCTAssertEqual(response.isFreshnessRefusal, expectRefusal)
        }
    }

    // MARK: - 400 / 422 (key dropped, never sent again)

    /// An outer 422 fails the request without sending it again: an outer status does not prove that the request
    /// did not run. The key configuration is dropped, so the next request fetches it afresh.
    func test422IsNotSentAgainAndTheNextRequestFetchesTheKey() async throws {
        let counters = Counters()
        let transport = makeTransport(counters: counters) { attempt, _ in
            attempt == 1 ? (Data("{\"error\":\"ohttp-key\"}".utf8), 422) : (Data(), 500)
        }

        let failure = await statusError(from: transport)

        XCTAssertEqual(failure?.code, 422)
        XCTAssertEqual(counters.posts, 1, "a 422 is never followed by a second post of the same request")
        XCTAssertEqual(counters.keyFetches, 1)

        let next = await statusError(from: transport)

        XCTAssertEqual(next?.code, 500)
        XCTAssertEqual(counters.posts, 2)
        XCTAssertEqual(counters.keyFetches, 2, "the next request fetches the key configuration afresh")
    }

    /// The refusal never quotes the relay's text.
    func test422DoesNotQuoteTheBody() async throws {
        let counters = Counters()
        let transport = makeTransport(counters: counters) { _, _ in
            (Data("{\"error\":\"ohttp-key\"}".utf8), 422)
        }

        let failure = await statusError(from: transport)

        XCTAssertEqual(failure?.code, 422)
        XCTAssertFalse(failure?.message.contains("ohttp-key") ?? true, "The relay's text is never quoted")
        XCTAssertEqual(counters.posts, 1)
    }

    /// A 400 or a 422 is a key problem whatever its body says, and never a reason to send the request again.
    func testEvery400And422IsSentOnceWhateverTheBody() async throws {
        for status in [400, 422] {
            for body in ["", "Bad Request", "{\"error\":\"something else\"}"] {
                let counters = Counters()
                let transport = makeTransport(counters: counters) { _, _ in (Data(body.utf8), status) }

                let failure = await statusError(from: transport)

                XCTAssertEqual(failure?.code, status, "status \(status), body \(body)")
                XCTAssertEqual(counters.posts, 1, "status \(status), body \(body)")
                XCTAssertEqual(counters.keyFetches, 1, "status \(status), body \(body)")
            }
        }
    }

    /// The gateway remembers every nonce it opens, so no two posts may carry the same ciphertext.
    func testEveryRequestIsSealedAfresh() async throws {
        let counters = Counters()
        let transport = makeTransport(counters: counters) { _, _ in (Data(), 500) }

        _ = await statusError(from: transport)
        _ = await statusError(from: transport)

        XCTAssertEqual(counters.postBodies.count, 2)
        XCTAssertNotEqual(counters.postBodies[0], counters.postBodies[1], "Every post must be a new sealing")
        for body in counters.postBodies {
            // hdr(7) || enc(32) || the sealed request and its tag
            XCTAssertGreaterThan(body.count, 7 + 32 + 16)
            XCTAssertEqual(body.prefix(1), Data([0x01]), "The key id leads the sealed request")
            XCTAssertEqual(body.dropFirst().prefix(6), Data([0x00, 0x20, 0x00, 0x01, 0x00, 0x01]), "X25519, HKDF-SHA256, AES-128-GCM")
        }
    }

    /// Only the outer status decides: a server error that quotes "HTTP 400" in its body is not a key problem.
    func testOtherStatusesAreNotRetried() async throws {
        for status in [401, 403, 404, 413, 426, 429, 500, 502, 503] {
            let counters = Counters()
            let transport = makeTransport(counters: counters) { _, _ in (Data("HTTP 400 ohttp-key".utf8), status) }

            let failure = await statusError(from: transport)

            XCTAssertEqual(failure?.code, status)
            XCTAssertEqual(counters.posts, 1, "status \(status)")
            XCTAssertEqual(counters.keyFetches, 1, "status \(status)")
        }
    }

    /// Only a 200 carries a sealed response.
    func testA2xxOtherThan200IsRefused() async throws {
        let counters = Counters()
        let transport = makeTransport(counters: counters) { _, _ in (OHTTPTestSupport.unopenableSealedResponse(), 204) }

        let failure = await statusError(from: transport)

        XCTAssertEqual(failure?.code, 204)
        XCTAssertEqual(counters.posts, 1)
    }

    /// The cached key is used again for the next request: one fetch serves both round trips.
    func testTheKeyConfigurationIsCachedUntilItExpires() async throws {
        let counters = Counters()
        let transport = makeTransport(counters: counters) { _, _ in (Data(), 500) }

        _ = await statusError(from: transport)
        _ = await statusError(from: transport)

        XCTAssertEqual(counters.keyFetches, 1)
        XCTAssertEqual(counters.posts, 2)
    }

    /// A response that does not open is an error, never a response with made-up content.
    func testAnUnopenableAnswerIsAnError() async throws {
        let counters = Counters()
        let transport = makeTransport(counters: counters) { _, _ in (OHTTPTestSupport.unopenableSealedResponse(), 200) }

        do {
            _ = try await transport.roundTrip(request: testRequest, timeoutMS: 5000)
            XCTFail("A sealed response that does not open must fail")
        } catch OHTTPError.binaryHttpError(let message) {
            // A failed open is a format failure (surfaced as INTERNAL), not a transport failure.
            XCTAssertFalse(message.isEmpty)
        } catch {
            XCTFail("Expected binaryHttpError, got \(error)")
        }
        XCTAssertEqual(counters.posts, 1)
    }

    /// Request text that is not ASCII (or ISO-8859-1 for a header value) is an error, where the Swift
    /// encoder trapped. Nothing is sent.
    func testNonAsciiRequestTextIsAnErrorNotACrash() async throws {
        let counters = Counters()
        let transport = makeTransport(counters: counters) { _, _ in (Data(), 200) }
        let request = OHTTPRequest(
            method: "GET",
            scheme: "https",
            authority: "gateway.test.zodl.com",
            path: "/caf\u{00e9}/\u{20ac}",
            headers: [],
            body: Data()
        )

        do {
            _ = try await transport.roundTrip(request: request, timeoutMS: 5000)
            XCTFail("A non-ASCII path must be refused")
        } catch OHTTPError.binaryHttpError {
            // expected
        } catch {
            XCTFail("Expected binaryHttpError, got \(error)")
        }
        XCTAssertEqual(counters.posts, 0)
    }

    // MARK: - DNS Fallback on Relay Failure

    /// What the DNS fallback asked and verified.
    private final class DNSFallback: @unchecked Sendable {
        var resolvers: [String] = []
        var verifiedNetworks: [String] = []
    }

    /// A DoH JSON answer under the testnet record name whose TXT value is an envelope signed for `network`
    /// (as the test verifier reads it: the real signature check is `OHTTPSignedConfigTests`).
    private func dohAnswer(network: String) -> Data {
        let keyId = OHTTPTestSupport.signingKeyId(for: network == "mainnet" ? .mainnet : .testnet)
        let envelope = Data("{\"v\":1,\"network\":\"\(network)\",\"key_id\":\"\(keyId)\"}".utf8).base64EncodedString()
        return Data(
            "{\"Status\":0,\"Answer\":[{\"name\":\"\(OHTTPTestSupport.testnetDNSName)\",\"type\":16,\"TTL\":300,\"data\":\"\\\"\(envelope)\\\"\"}]}".utf8
        )
    }

    func testDNSFallbackVerifiesEachEnvelopeForTheGatewayNetworkInResolverOrder() async throws {
        let counters = Counters()
        let fallback = DNSFallback()
        let accept = OHTTPTestSupport.makeKeyVerifier()
        // The verifier of this transport refuses an envelope of the other network, as the native one does.
        let verifier: OHTTPTransport.KeyVerifier = { envelope, now in
            let network = (try? JSONSerialization.jsonObject(with: envelope) as? [String: Any])?["network"] as? String ?? "?"
            fallback.verifiedNetworks.append(network)
            guard network == "testnet" else {
                throw OHTTPError.keyConfigError("signed for \(network), not testnet")
            }
            return try accept(envelope, now)
        }

        let transport = OHTTPTransport(
            gatewayHost: OHTTPTestSupport.testnetHost,
            relayURL: "https://testnet-operator-relay.example.invalid/relay",
            testKeyVerifier: verifier,
            keyCache: OHTTPKeyCache(),
            httpSender: { request, _ in
                let url = request.url?.absoluteString ?? ""
                if url.hasSuffix("/ohttp-configs/signed") {
                    counters.keyFetches += 1
                    return (Data(), OHTTPTestSupport.response(for: request.url, status: 500))
                }
                if let host = request.url?.host, host == "cloudflare-dns.com" || host == "dns.google" {
                    fallback.resolvers.append(host)
                    XCTAssertEqual(request.value(forHTTPHeaderField: "User-Agent"), "zodl-ohttp/1", "the DoH query carries the fixed User-Agent")
                    XCTAssertEqual(request.value(forHTTPHeaderField: "Accept"), "application/dns-json")
                    // Cloudflare serves a mainnet envelope under the testnet name, Google the testnet one.
                    let network = host == "cloudflare-dns.com" ? "mainnet" : "testnet"
                    return (self.dohAnswer(network: network), OHTTPTestSupport.response(for: request.url, status: 200))
                }
                counters.posts += 1
                return (OHTTPTestSupport.unopenableSealedResponse(), OHTTPTestSupport.response(for: request.url, status: 200))
            }
        )

        _ = await statusError(from: transport)

        XCTAssertEqual(counters.keyFetches, 1, "the relay is asked once before DNS")
        XCTAssertEqual(fallback.resolvers, ["cloudflare-dns.com", "dns.google"], "the resolvers are asked in order, the next one once an envelope is refused")
        XCTAssertEqual(fallback.verifiedNetworks, ["mainnet", "testnet"], "every DNS envelope is verified for the gateway's network before it is used")
        XCTAssertEqual(counters.posts, 1, "the request is posted with the key of the first envelope that verified")
    }
}

