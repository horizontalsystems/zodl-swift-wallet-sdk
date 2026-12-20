//
//  OHTTPTransport.swift
//  ZODLSwiftWalletSDK
//
//  OHTTP (RFC 9458) client transport: seals a request to the gateway's key, POSTs it to the relay and opens
//  the gateway's response. The protocol — key selection, the signed key-configuration envelope, Binary HTTP,
//  HPKE, the rules on the relay's answer and the choice among several relays — is the shared Rust core's (see
//  `OHTTPNative`); this actor owns the I/O and the key cache.
//
//  A network may have several relays in front of its gateway. The transport's `relayURL` is the stable one,
//  the first listed: the identity of the key cache and of the route's health, and the first source of the
//  signed key configuration. Each post goes to a relay the core chooses for that post alone, and its outcome
//  is reported back, so that a failing relay is held out of later choices. A request is never sent twice:
//  it moves to another relay only when nothing was sent (its relay is paused by an earlier 429).
//

import Foundation
import os

/// Delegate that refuses HTTP redirects to prevent tracking and fingerprinting.
/// A relay or key-config server attempting a redirect is an attack vector.
private final class RedirectRefusingDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    static let shared = RedirectRefusingDelegate()

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        // Refuse all redirects by passing nil to the completion handler.
        // The task will complete with the redirect response instead of following it.
        completionHandler(nil)
    }

    /// The relay POST body is a stream with no replacement, so the session cannot transparently send the
    /// same sealed bytes a second time (an `enc_request` resent byte for byte is a replay).
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        needNewBodyStream completionHandler: @escaping (InputStream?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Process-wide state of the OHTTP transports: the verified key configuration of each stable relay, gateway
/// and sender kind (Tor or not), fetched once (concurrent fetches share one) and reused by every transport
/// until it expires; and the `Retry-After` of the last 429 through each relay and sender kind.
actor OHTTPKeyCache {
    static let shared = OHTTPKeyCache()

    private var keys: [String: OHTTPVerifiedKey] = [:]
    private var fetches: [String: Task<OHTTPVerifiedKey, Error>] = [:]
    private var notBefore: [String: Date] = [:]
    private let testWaiterEnrolled: @Sendable () -> Void

    /// Tests acknowledge enrollment after task selection without suspending the shared fetch owner.
    init(testWaiterEnrolled: @escaping @Sendable () -> Void = {}) {
        self.testWaiterEnrolled = testWaiterEnrolled
    }

    func store(_ key: OHTTPVerifiedKey?, for cacheKey: String) {
        keys[cacheKey] = key
    }

    /// Forgets the key of `cacheKey` if it still is `key`, the one a refused request was sealed to. A newer key,
    /// which another request fetched meanwhile, stays: the refusal says nothing about it.
    func drop(_ key: OHTTPVerifiedKey, for cacheKey: String) {
        if keys[cacheKey] == key {
            keys[cacheKey] = nil
        }
    }

    /// The cached key of `cacheKey` if `accept` takes it, else the key `fetch` returns, stored. Checked and
    /// started in one step: a call while a fetch for the same entry is under way waits for that one, and
    /// one that comes after it finds its key. The fetch is shared, so a caller that is cancelled stops
    /// waiting (`CancellationError`) while the fetch runs on for the others and its key is still stored.
    func key(
        for cacheKey: String,
        accept: @Sendable (OHTTPVerifiedKey) -> Bool,
        fetch: @escaping @Sendable () async throws -> OHTTPVerifiedKey
    ) async throws -> OHTTPVerifiedKey {
        if let cached = keys[cacheKey], accept(cached) {
            return cached
        }
        let task = fetches[cacheKey] ?? startFetch(for: cacheKey, fetch)
        testWaiterEnrolled()
        do {
            return try await Self.waitCancellable(task)
        } catch let failure as KeyFetchFailure {
            OHTTPHealthTraffic.current?.classify(failure.outcome)
            throw failure.underlying
        }
    }

    /// Bounded submissions own uncached work, so cancellation cannot leave a shared fetch sending.
    func submissionKey(
        for cacheKey: String,
        accept: (OHTTPVerifiedKey) -> Bool,
        fetch: () async throws -> OHTTPVerifiedKey
    ) async throws -> OHTTPVerifiedKey {
        _ = try SubmissionBudget.current?.remainingMilliseconds()
        if let cached = keys[cacheKey], accept(cached) { return cached }
        let key = try await fetch()
        keys[cacheKey] = key
        return key
    }

    private struct KeyFetchFailure: Error {
        let underlying: Error
        let outcome: OHTTPHealthOutcome
    }

    private func startFetch(
        for cacheKey: String,
        _ fetch: @escaping @Sendable () async throws -> OHTTPVerifiedKey
    ) -> Task<OHTTPVerifiedKey, Error> {
        let task = Task<OHTTPVerifiedKey, Error> {
            let result: Result<OHTTPVerifiedKey, Error>
            do {
                result = .success(try await fetch())
            } catch {
                result = .failure(KeyFetchFailure(
                    underlying: error,
                    outcome: OHTTPHealthTraffic.current?.failure ?? OHTTPHealthTraffic.outcome(error)
                ))
            }
            self.finishFetch(for: cacheKey, result)
            return try result.get()
        }
        fetches[cacheKey] = task
        return task
    }

    private func finishFetch(for cacheKey: String, _ result: Result<OHTTPVerifiedKey, Error>) {
        fetches[cacheKey] = nil
        if case .success(let key) = result {
            keys[cacheKey] = key
        }
    }

    /// `task.value`, unless the caller is cancelled first: then `CancellationError`, and `task` is left
    /// running (`Task.value` itself waits for the task whatever happens to the caller).
    static func waitCancellable(_ task: Task<OHTTPVerifiedKey, Error>) async throws -> OHTTPVerifiedKey {
        let outcome = FirstOutcome()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                outcome.deliver(to: continuation)
                Task {
                    do {
                        outcome.resume(with: .success(try await task.value))
                    } catch {
                        outcome.resume(with: .failure(error))
                    }
                }
            }
        } onCancel: {
            outcome.resume(with: .failure(CancellationError()))
        }
    }

    /// Resumes one continuation with the first of the outcomes it is given, whichever comes first, the
    /// continuation or the outcome.
    private final class FirstOutcome: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation: CheckedContinuation<OHTTPVerifiedKey, Error>?
        private var outcome: Result<OHTTPVerifiedKey, Error>?

        func deliver(to continuation: CheckedContinuation<OHTTPVerifiedKey, Error>) {
            lock.lock()
            if let outcome {
                lock.unlock()
                continuation.resume(with: outcome)
                return
            }
            self.continuation = continuation
            lock.unlock()
        }

        func resume(with result: Result<OHTTPVerifiedKey, Error>) {
            lock.lock()
            guard outcome == nil else {
                lock.unlock()
                return
            }
            outcome = result
            let continuation = self.continuation
            self.continuation = nil
            lock.unlock()
            continuation?.resume(with: result)
        }
    }

    func backoffDeadline(for cacheKey: String) -> Date? {
        notBefore[cacheKey]
    }

    func setBackoff(until deadline: Date, for cacheKey: String) {
        notBefore[cacheKey] = max(deadline, notBefore[cacheKey] ?? deadline)
    }
}

/// Rotates relay connections while protecting senders that have not registered their tasks yet.
final class RotatingSession: Sendable {
    /// Protects task creation, not task completion. Registered tasks survive graceful retirement.
    final class Lease: Sendable {
        let session: URLSession
        private let onRelease: OSAllocatedUnfairLock<(@Sendable () -> Void)?>

        init(session: URLSession, onRelease: @escaping @Sendable () -> Void) {
            self.session = session
            self.onRelease = OSAllocatedUnfairLock(initialState: onRelease)
        }

        func release() {
            let released = onRelease.withLock { onRelease in
                defer { onRelease = nil }
                return onRelease
            }
            released?()
        }

        deinit { release() }
    }

    private final class Generation: Sendable {
        private struct State {
            var leases = 0
            var retired = false
        }

        let session: URLSession
        let created: Date
        private let state = OSAllocatedUnfairLock(initialState: State())
        private let retireSession: @Sendable (URLSession) -> Void

        init(session: URLSession, created: Date, retireSession: @escaping @Sendable (URLSession) -> Void) {
            self.session = session
            self.created = created
            self.retireSession = retireSession
        }

        func acquire() -> Lease {
            state.withLock { $0.leases += 1 }
            return Lease(session: session) { self.release() }
        }

        func release() {
            let invalidate = state.withLock { state in
                state.leases -= 1
                return state.retired && state.leases == 0
            }
            if invalidate { retireSession(session) }
        }

        func retire() {
            let invalidate = state.withLock { state in
                guard !state.retired else { return false }
                state.retired = true
                return state.leases == 0
            }
            if invalidate { retireSession(session) }
        }
    }

    private let current = OSAllocatedUnfairLock<Generation?>(initialState: nil)
    private let lifetime: TimeInterval
    private let makeSession: @Sendable () -> URLSession
    private let retireSession: @Sendable (URLSession) -> Void

    init(
        lifetime: TimeInterval,
        makeSession: @escaping @Sendable () -> URLSession = { @Sendable in OHTTPTransport.makeSession() },
        retireSession: @escaping @Sendable (URLSession) -> Void = { $0.finishTasksAndInvalidate() }
    ) {
        self.lifetime = lifetime
        self.makeSession = makeSession
        self.retireSession = retireSession
    }

    func acquire(now: Date = Date()) -> Lease {
        let (lease, retired) = current.withLock { current -> (Lease, Generation?) in
            if let current, now.timeIntervalSince(current.created) < lifetime {
                return (current.acquire(), nil)
            }
            let retired = current
            let fresh = Generation(session: makeSession(), created: now, retireSession: retireSession)
            current = fresh
            return (fresh.acquire(), retired)
        }
        // Foundation callbacks must never run under an ownership lock.
        retired?.retire()
        return lease
    }

    deinit {
        current.withLock { $0 }?.retire()
    }
}

/// The headers every outer request to a relay carries.
enum OHTTPRelayHeaders {
    /// Identical on every platform and build, so that a relay cannot tell clients apart by app version or OS.
    /// Set on each request: a session-level header would not replace URLSession's own.
    static let userAgent = "zodl-ohttp/1"
}

actor OHTTPTransport {
    /// Pluggable HTTP sender for the relay POST (and the key-config GET).
    /// Device → Tor → relay when Tor is enabled; device → relay otherwise.
    /// The Int parameter is the per-request maximum response size in bytes.
    typealias HTTPSender = (URLRequest, Int) async throws -> (Data, HTTPURLResponse)

    /// Test-only replacement for the native verification of the signed key configuration: the pinned
    /// signing keys have no private half to sign a test envelope with.
    typealias KeyVerifier = (_ envelope: Data, _ now: Date) throws -> OHTTPVerifiedKey

    /// Dedicated session for the OHTTP hops. Ephemeral + no cookies + no cache so that nothing a relay
    /// or gateway returns (e.g. Set-Cookie) can be stored and replayed, which would link a wallet's
    /// requests across IPs / Tor circuits. Delegate refuses redirects (3xx responses surface as errors
    /// rather than being followed). Scoped to this transport; the app's URLSession.shared is untouched.
    ///
    /// The session is replaced every ``sessionLifetime``, so the relay does not see one connection for
    /// the whole life of the app: connection lifetime is linkable metadata.
    @TaskLocal static var sessionBox = RotatingSession(lifetime: sessionLifetime)

    /// A task-scoped gate lets tests pause after acquisition without affecting unrelated requests.
    @TaskLocal static var beforeSessionSetupForTesting: (@Sendable () async throws -> Void)?

    /// How long one relay session, and so its connections, is used before a new one replaces it.
    internal static let sessionLifetime: TimeInterval = 10 * 60

    /// Makes the relay session. No resource timeout is set: non-streaming exchanges enforce
    /// their 100s deadline per task, while streaming exchanges (mempool long poll, SSE) last
    /// as long as the gateway keeps them open (~25s for mempool, unbounded for SSE).
    static func makeSession() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.httpCookieAcceptPolicy = .never
        cfg.httpShouldSetCookies = false
        cfg.httpCookieStorage = nil
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.httpAdditionalHeaders = nil
        cfg.waitsForConnectivity = false
        return URLSession(configuration: cfg, delegate: RedirectRefusingDelegate.shared, delegateQueue: nil)
    }

    /// Test-only accessor for the session configuration.
    internal static var sessionConfigurationForTesting: URLSessionConfiguration {
        let lease = sessionBox.acquire()
        defer { lease.release() }
        return lease.session.configuration
    }

    /// Fixed `User-Agent` and `Accept-Language` of a DoH query, so URLSession does not add the app's name
    /// and build, the CFNetwork and Darwin versions, or the device locale. The relay requests take theirs
    /// from the core's profile lists, which carry the same two values.
    internal static let fixedRelayHeaders: [(name: String, value: String)] = [
        ("User-Agent", OHTTPRelayHeaders.userAgent),
        ("Accept-Language", "en")
    ]

    /// The longest relay `Retry-After` that is honoured.
    internal static let maxRetryAfter: TimeInterval = 120

    /// The pause a 429 without a usable `Retry-After` starts: the Client's own back-off (ZIP "Outer
    /// response contract", reference default 30 s), the same value as the slipstream and Android clients.
    internal static let defaultRateLimitPause: TimeInterval = 30

    /// The most of a non-2xx relay answer (an error page) that is read, a fixed guard whatever the call's
    /// own ceiling: an error body has nothing a client needs beyond its first bytes, and the ceiling of a
    /// sealed response is no measure for it. The read stops there and the answer is reported by its
    /// status, with its headers (a 429's `Retry-After` among them) intact.
    internal static let maxErrorBodyBytes = 64 * 1024

    /// Maximum size of a signed key-configuration response (96 KiB, the limit of the version 2 envelope; a
    /// version 1 envelope is still held to 64 KiB when it is verified). ZIP MUST: clients bound the key-config
    /// response while reading.
    internal static let maxKeyConfigBytes = 96 * 1024

    /// Maximum size of an OHTTP relay response (256 MiB sealed response + 1 MiB framing overhead).
    /// ZIP MUST: "A Client MUST bound the total size of the Chunked OHTTP response it reads ... MUST
    /// enforce the limit while reading, counting the sealed octets ... and MUST abort the read and fail
    /// the call as soon as it is exceeded."
    internal static let maxRelayResponseBytes = (256 * 1024 * 1024) + (1024 * 1024)

    /// The gateway host the requests are addressed to. It picks the network, and so the installed signing key
    /// the signed key configuration is checked against.
    private let gatewayHost: String
    nonisolated let healthRoute: OHTTPHealthRoute
    let relayURL: String
    private let connectTimeoutMS: Int
    private let keyFetchTimeoutMS: Int
    private let keyCache: OHTTPKeyCache
    /// The key-configuration entry of this relay, gateway and sender kind in ``keyCache``, under the OHTTP
    /// configuration installed when the transport was made (``keyCacheKey(relayURL:gatewayHost:viaTor:)``).
    private let cacheKey: String
    /// Whether the posts go over Tor: part of each relay's back-off entry in ``keyCache``.
    private let viaTor: Bool
    private let httpSender: HTTPSender
    /// Sender of the relay POST whose answer is read as it arrives (``stream(request:timeoutMS:)``).
    let streamSender: StreamSender
    /// Makes the decoder of a sealed answer read as it arrives. Tests replace the native one.
    let streamDecoderFactory: StreamDecoderFactory
    /// Optional client trace ID prefix. When set, every outer OHTTP POST to the relay carries
    /// `X-Client-Trace-Id: <prefix>-<uuid>` so a tester can tag and follow requests end-to-end in
    /// Grafana (relay → gateway → downstream). The prefix is sanitised to `[A-Za-z0-9._:-]` and
    /// truncated so the full header value ≤ 64 chars.
    ///
    /// **Privacy warning:** a custom trace ID makes that wallet's requests linkable across relay
    /// and gateway logs. DEBUG ONLY. Never set in release builds. Off by default.
    private let clientTraceIdPrefix: String?
    /// The wallet's network. When set, a key configuration of the other network is refused.
    private let walletNetwork: NetworkType?
    /// Test-only: fixed clock for signature verification (bypasses Date()).
    private let testNow: Date?
    /// Test-only: verifies the key configuration instead of the native code.
    private let testKeyVerifier: KeyVerifier?

    private static let keyFetchSuccessStatus = 200

    init(
        gatewayHost: String,
        relayURL: String,
        connectTimeoutMS: Int = 15000,
        keyFetchTimeoutMS: Int = 15000,
        clientTraceIdPrefix: String? = nil,
        walletNetwork: NetworkType? = nil,
        testNow: Date? = nil,
        testKeyVerifier: KeyVerifier? = nil,
        viaTor: Bool = false,
        keyCache: OHTTPKeyCache = .shared,
        streamSender: @escaping StreamSender = { request, maxBytes in
            try await OHTTPTransport.streamedData(for: request, maxBytes: maxBytes)
        },
        streamDecoderFactory: @escaping StreamDecoderFactory = { try $0.streamDecoder() },
        httpSender: @escaping HTTPSender = { request, maxBytes in
            let (data, response) = try await OHTTPTransport.boundedDataWithDeadline(
                for: request,
                maxBytes: maxBytes
            )
            guard let httpResponse = response as? HTTPURLResponse else {
                throw OHTTPError.transportError("Invalid response type")
            }
            return (data, httpResponse)
        }
    ) {
        // The relay URL is checked for https at request time (see httpGet/httpPost).
        self.gatewayHost = gatewayHost
        self.healthRoute = OHTTPHealthRoute(network: walletNetwork ?? .mainnet, gatewayHost: gatewayHost, relayURL: relayURL, viaTor: viaTor)
        self.relayURL = relayURL
        self.connectTimeoutMS = connectTimeoutMS
        self.keyFetchTimeoutMS = keyFetchTimeoutMS
        self.clientTraceIdPrefix = clientTraceIdPrefix
        self.walletNetwork = walletNetwork
        self.testNow = testNow
        self.testKeyVerifier = testKeyVerifier
        self.keyCache = keyCache
        self.cacheKey = Self.keyCacheKey(relayURL: relayURL, gatewayHost: gatewayHost, viaTor: viaTor)
        self.viaTor = viaTor
        self.httpSender = httpSender
        self.streamSender = streamSender
        self.streamDecoderFactory = streamDecoderFactory
    }

    /// The ``OHTTPKeyCache`` entry of the key of `gatewayHost` fetched through `relayURL` by a Tor (`viaTor`) or
    /// a clearnet sender, under the OHTTP configuration installed now. A cached key is not checked again, so a key
    /// verified under an earlier configuration, maybe for the other network or under another signing key, must
    /// never be found under a later one.
    static func keyCacheKey(relayURL: String, gatewayHost: String, viaTor: Bool) -> String {
        "\(OHTTPEndpoints.configurationGeneration)|\(relayURL)|\(gatewayHost.lowercased())|\(viaTor ? "tor" : "direct")"
    }

    /// Fetches (or returns the cached) gateway key using the signed envelope.
    /// Derives the signed config URL from relayURL and verifies it in the shared core.
    func keyConfig(forceRefresh: Bool = false) async throws -> OHTTPVerifiedKey {
        let profile = try OHTTPNative.profileInfo()

        // Diagnostics own their key work independently. Cancelling their bounded read cannot
        // cancel another consumer's shared real-request fetch or leave a probe-only fetch alive.
        if let budget = OHTTPHealthProbe.budget {
            try budget.check()
            let key = try await fetchKeyConfig(profile: profile)
            budget.completedKeyConfiguration()
            return key
        }

        if SubmissionBudget.current != nil {
            return try await keyCache.submissionKey(
                for: cacheKey,
                accept: { !forceRefresh && profile.isFresh($0, at: Date()) },
                fetch: { [self] in try await self.fetchKeyConfig(profile: profile) }
            )
        }

        // The cached key is used while the profile says it is fresh.
        return try await keyCache.key(
            for: cacheKey,
            accept: { !forceRefresh && profile.isFresh($0, at: Date()) },
            fetch: { [self] in try await self.fetchKeyConfig(profile: profile) }
        )
    }

    /// Fetches the signed key configuration through the relays and verifies it: through the stable relay
    /// (``relayURL``) first, then through the other relays of its list in order, and only when every relay
    /// failed, from DNS-over-HTTPS. The relays of a list share the key-fetch time, so that one that does not
    /// answer leaves time for the next: the stable relay gets half of it (at least 3 s, at most 10 s), each
    /// other one an equal part of what is left. A single relay has all of it. A 429 is not such a failure: the relay's pause (answered now, or left by an
    /// earlier 429) is back-off, and that relay is passed over; when every relay is paused the fetch fails with
    /// the pause, without any DNS query (ZIP "Outer response contract", "Key configuration"). A failed fetch
    /// is not reported against a relay. Configuration errors (non-https URLs, unknown gateway) fail closed
    /// without any network requests. A relay that a valid version 2 relay weights object excludes is passed over
    /// (no request of any kind goes to it); when every relay is excluded, the key configuration comes from DNS.
    private func fetchKeyConfig(profile: OHTTPProfileInfo) async throws -> OHTTPVerifiedKey {
        // Validate every relay URL and its signed config URL before any network call
        let relays = keySources().filter { OHTTPNative.relayPermitted($0, for: gatewayHost) }
        let signedURLs = try relays.map { try Self.signedConfigURL(of: $0, gatewayHost: gatewayHost) }

        var relayError: Error? = relays.isEmpty ? OHTTPError.transportError("Every OHTTP relay is excluded now") : nil
        var rateLimit: Error?
        let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(max(0, keyFetchTimeoutMS)) * 1_000_000
        for (index, (relay, signedURL)) in zip(relays, signedURLs).enumerated() {
            var timeoutMS = keyFetchTimeoutMS
            if relays.count > 1 {
                if index == 0 {
                    timeoutMS = Self.stableRelayKeyFetchTimeoutMS(of: keyFetchTimeoutMS)
                } else {
                    try OHTTPHealthProbe.budget?.check()
                    let now = DispatchTime.now().uptimeNanoseconds
                    guard deadline > now else { break }
                    timeoutMS = Int((deadline - now) / 1_000_000) / (relays.count - index)
                    guard timeoutMS > 0 else { break }
                }
            }
            // Excluded since the list was drawn up (a relay weights object taken meanwhile): passed over.
            guard OHTTPNative.relayPermitted(relay, for: gatewayHost) else {
                relayError = relayError ?? OHTTPError.transportError("The OHTTP relay is excluded now")
                continue
            }
            do {
                let key = try await fetchKeyConfigFromRelay(relay: relay, signedURL: signedURL, timeoutMS: timeoutMS, profile: profile)
                // The key stands; the relay weights object alone is looked for further when one is due.
                let rest = Array(zip(relays, signedURLs).dropFirst(index + 1))
                try await lookForRelayWeights(after: key, among: rest, deadline: deadline, profile: profile)
                return key
            } catch OHTTPError.httpStatusError(let status, let message) where status == 429 {
                rateLimit = rateLimit ?? OHTTPError.httpStatusError(statusCode: status, message: message)
            } catch {
                if error is CancellationError || (error as? OHTTPError)?.endsTheKeyFetch == true { throw error }
                let outcome = OHTTPHealthTraffic.current?.failure ?? OHTTPHealthTraffic.outcome(error)
                switch outcome {
                case .policyRejected, .rateLimited, .configurationFailure, .responseRejected:
                    OHTTPHealthTraffic.current?.classify(outcome)
                default: break
                }
                if OHTTPHealthProbe.budget != nil, case .rateLimited = outcome { throw error }
                relayError = relayError ?? error
            }
        }
        guard let relayError else {
            throw rateLimit ?? OHTTPError.transportError("No OHTTP relay")
        }
        return try await fetchKeyConfigFromDNS(relayError: relayError)
    }

    /// Fetches the signed key configuration through `relay`.
    /// The signed config URL is pre-validated by fetchKeyConfig.
    private func fetchKeyConfigFromRelay(
        relay: String,
        signedURL: String,
        timeoutMS: Int,
        profile: OHTTPProfileInfo
    ) async throws -> OHTTPVerifiedKey {
        // Fetch JSON via hardened httpSender (not URLSession.shared)
        let jsonData = try await httpGet(url: signedURL, relay: relay, timeoutMS: timeoutMS, profile: profile)

        // Verify through the core (fail-closed: any verification failure throws)
        let verified = try await verifiedKey(in: jsonData, now: testNow ?? Date())

        try checkNetworkBinding(of: verified)
        return verified
    }

    /// Nit: extracted duplicated network-check block
    private func checkNetworkBinding(of verified: OHTTPVerifiedKey) throws {
        guard let walletNetwork else { return }
        let walletIsTestnet = (walletNetwork == .testnet)
        guard verified.isTestnet == walletIsTestnet else {
            let keyNetwork = verified.isTestnet ? "testnet" : "mainnet"
            let walletNetworkStr = walletIsTestnet ? "testnet" : "mainnet"
            throw OHTTPError.keyConfigError(
                "Key configuration network (\(keyNetwork)) does not match wallet network (\(walletNetworkStr))"
            )
        }
    }

    /// HTTP GET for DoH queries (adds Accept: application/dns-json header).
    private func httpGetForDNS(url: String, timeoutMS: Int) async throws -> Data {
        guard let urlObj = URL(string: url) else {
            throw OHTTPError.transportError("Invalid DoH URL: \(url)")
        }

        var request = URLRequest(url: urlObj)
        request.httpMethod = "GET"
        // The fixed headers keep URLSession from naming the app build, the OS and the locale to the
        // resolver.
        for (name, value) in Self.fixedRelayHeaders {
            request.setValue(value, forHTTPHeaderField: name)
        }
        request.setValue("application/dns-json", forHTTPHeaderField: "Accept")
        request.timeoutInterval = TimeInterval(timeoutMS) / 1000.0

        // Resolver responses are auxiliary key sources, not evidence about the selected relay.
        // Keep the probe budget and dispatch tracking active while isolating health attribution.
        let (data, response) = try await OHTTPHealthTraffic.$current.withValue(nil) {
            try await send(request, maxBytes: 64 * 1024) // 64 KiB limit for DoH
        }

        guard let httpResponse = response as? HTTPURLResponse else {
            throw OHTTPError.transportError("DoH response is not HTTP")
        }

        guard (200...299).contains(httpResponse.statusCode) else {
            throw OHTTPError.transportError("DoH query failed: HTTP \(httpResponse.statusCode)")
        }

        return data
    }

    /// Performs one OHTTP round trip: one post, never sent again. An outer 400 or 422 drops the cached key
    /// configuration, so that the next request fetches it afresh, and fails this request: an outer status, which
    /// anything between the client and the gateway can write, does not prove that the request did not run.
    private func roundTripOnce(request: OHTTPRequest, timeoutMS: Int, health: OHTTPHealthTraffic) async throws -> OHTTPResponse {
        health.advance(.keyConfiguration)
        let key = try await self.keyConfig()

        health.advance(.connection)
        let completed = try await exchange(key: key, request: request, timeoutMS: timeoutMS)
        switch completed {
        case .response(let response):
            return response

        case .refetchKeyConfig(let status):
            await dropKeyConfig(key)
            throw Self.keyConfigRefusal(status: status)

        case .refused(let status, let detail):
            let message = "Relay/gateway returned HTTP \(status)\(detail.isEmpty ? "" : ": \(detail)")"
            throw OHTTPError.httpStatusError(statusCode: status, message: message)

        case .wrongMediaType(let contentType):
            OHTTPHealthTraffic.current?.classify(.responseRejected)
            throw OHTTPError.transportError("Relay/gateway answered \(contentType), not a sealed response")
        }
    }

    /// One post: seals the request afresh, posts it to the relay chosen for it and lets the core classify and
    /// open the answer. The outcome is reported to the core's relay selector.
    private func exchange(
        key: OHTTPVerifiedKey,
        request: OHTTPRequest,
        timeoutMS: Int
    ) async throws -> OHTTPCompleted {
        // The sealing is used for this post only (under the call's suite, `OHTTPSuitePin.current`). If the post
        // fails, `sealed.pending` is released with it.
        let sealed = try OHTTPNative.encapsulate(key: key, request: request)

        let relay = try await relayForPost()
        let post = try Self.budgeted(relayPost(url: relay.url, body: sealed.body, timeoutMS: timeoutMS))
        let sent = OHTTPRelayAttempt(relay: relay, sentAt: OHTTPNative.relayClockNow(), timeout: post.timeoutInterval)
        let answer: (data: Data, response: HTTPURLResponse)
        do {
            answer = try await httpPost(post, sent: sent)
        } catch {
            // The sender saw an outer 400 or 422 and then failed to read its body: the key is refused all the
            // same, whatever became of the body.
            if Self.isKeyConfigRefusal(OHTTPHealthTraffic.current?.outerStatus) {
                await dropKeyConfig(key)
            }
            throw error
        }
        let (data, httpResponse) = answer
        if Self.isKeyConfigRefusal(httpResponse.statusCode) {
            await dropKeyConfig(key)
        }

        OHTTPHealthTraffic.current?.advance(.responseBody)
        let completed: OHTTPCompleted
        do {
            completed = try sealed.pending.complete(
                status: httpResponse.statusCode,
                contentType: httpResponse.value(forHTTPHeaderField: "Content-Type"),
                body: data,
                attempt: 0
            )
        } catch {
            sent.failed(with: error)
            throw error
        }
        sent.report(completed)
        return completed
    }

    // MARK: - HTTP

    private func httpGet(url: String, relay: String, timeoutMS: Int, profile: OHTTPProfileInfo) async throws -> Data {
        // Validate https at request time to prevent downgrade attacks without crashing the app
        guard url.lowercased().hasPrefix("https://") else {
            throw OHTTPError.transportError("OHTTP endpoints must use https: \(url)")
        }

        guard let urlObj = URL(string: url) else {
            throw OHTTPError.transportError("Invalid URL: \(url)")
        }

        var request = URLRequest(url: urlObj, timeoutInterval: TimeInterval(timeoutMS) / 1000.0)
        request.httpMethod = "GET"
        for (name, value) in OHTTPNative.keyFetchHeaders(profile: profile, gatewayHost: gatewayHost) {
            request.setValue(value, forHTTPHeaderField: name)
        }

        if profile.traceOnKeyFetch, let prefix = clientTraceIdPrefix {
            let traceId = generateClientTraceId(prefix: prefix)
            request.setValue(traceId, forHTTPHeaderField: "X-Client-Trace-Id")
        }

        try await checkRelayBackoff(relay: relay)
        let (data, httpResponse) = try await send(request, maxBytes: Self.maxKeyConfigBytes)
        await noteRelayAnswer(
            status: httpResponse.statusCode,
            retryAfter: httpResponse.value(forHTTPHeaderField: "Retry-After"),
            relay: relay
        )

        guard httpResponse.statusCode == Self.keyFetchSuccessStatus else {
            throw OHTTPError.httpStatusError(
                statusCode: httpResponse.statusCode,
                message: "Key config fetch failed: HTTP \(httpResponse.statusCode)"
            )
        }

        return data
    }

    /// The relay POST of a sealed request: the profile's headers (the fixed `User-Agent` and
    /// `Accept-Language` among them) and, in a debug build with a prefix set, a trace id.
    func relayPost(url: String, body: Data, timeoutMS: Int) throws -> URLRequest {
        // Validate https at request time to prevent downgrade attacks without crashing the app
        guard url.lowercased().hasPrefix("https://") else {
            throw OHTTPError.transportError("OHTTP endpoints must use https: \(url)")
        }

        guard let urlObj = URL(string: url) else {
            throw OHTTPError.transportError("Invalid URL: \(url)")
        }

        let profile = try OHTTPNative.profileInfo()
        var request = URLRequest(url: urlObj, timeoutInterval: TimeInterval(timeoutMS) / 1000.0)
        request.httpMethod = "POST"
        request.httpBody = body

        for (name, value) in profile.postHeaders {
            request.setValue(value, forHTTPHeaderField: name)
        }

        if let prefix = clientTraceIdPrefix {
            let traceId = generateClientTraceId(prefix: prefix)
            request.setValue(traceId, forHTTPHeaderField: "X-Client-Trace-Id")
        }
        return request
    }

    /// Records the pause of a 429 through `relay` (default ``relayURL``), which every later post to it waits
    /// out: its `Retry-After`, or ``defaultRateLimitPause`` when the answer carries none that can be read (ZIP
    /// "Outer response contract": "otherwise SHOULD wait 30 s (reference default)").
    func noteRelayAnswer(status: Int, retryAfter: String?, relay: String? = nil) async {
        OHTTPHealthTraffic.current?.outerResponse(status: status, retryAfter: retryAfter)
        guard status == 429 else { return }
        let delay = Self.retryAfter(retryAfter) ?? Self.defaultRateLimitPause
        let pausedRelay = relay ?? relayURL
        // The core's choice passes the paused relay over, so that the relay it picks is one a post goes to. Told
        // first, synchronously: while this actor waits on the cache below, another request may already choose.
        // Not over Tor: the core's pause is keyed by the bare relay URL, which the direct paths share.
        if !viaTor, relayList().configured {
            OHTTPNative.noteRelayPause(pausedRelay, delay: delay)
        }
        await keyCache.setBackoff(until: Date().addingTimeInterval(delay), for: backoffKey(for: pausedRelay))
    }

    /// Fails at once, without sending, while the pause of an earlier 429 through `relay` (default
    /// ``relayURL``) runs (ZIP "Outer response contract": a call made during the pause is failed locally, as a
    /// 429).
    func checkRelayBackoff(relay: String? = nil) async throws {
        guard let remaining = await relayPauseRemaining(relay: relay) else { return }
        OHTTPHealthTraffic.current?.relayRateLimited(
            until: OHTTPHealthClock.nowNanoseconds + UInt64(remaining * 1_000_000_000)
        )
        throw OHTTPError.httpStatusError(
            statusCode: 429,
            message: "relay rate limit: not sent, \(Int(remaining.rounded(.up)))s of the relay's pause left"
        )
    }

    /// The delay of a `Retry-After` value in the delay-seconds form, capped at ``maxRetryAfter``; nil for a
    /// missing, malformed or date-form value.
    static func retryAfter(_ value: String?) -> TimeInterval? {
        guard let value, let seconds = UInt64(value.trimmingCharacters(in: .whitespaces)) else { return nil }
        return min(TimeInterval(seconds), maxRetryAfter)
    }

    /// Generates a client trace ID from the given prefix: `<sanitized-prefix>-<uuid>`, truncated to
    /// 64 chars. The prefix is sanitised to match `^[A-Za-z0-9._:-]+$` (relay/gateway requirement)
    /// and must start with a letter or digit (ZIP 2198-2199). Leading non-alphanumerics are stripped,
    /// then falls back to "x" when empty.
    private func generateClientTraceId(prefix: String) -> String {
        let allowedCharacters = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:-")
        let sanitized = prefix.unicodeScalars.filter { allowedCharacters.contains($0) }.map { String($0) }.joined()

        // Strip leading non-alphanumerics (must start with letter or digit per ZIP 2198-2199)
        let alphanumeric = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
        let stripped = sanitized.drop(while: { !alphanumeric.contains($0.unicodeScalars.first!) })
        let effectivePrefix = stripped.isEmpty ? "x" : String(stripped)

        let uuid = UUID().uuidString
        let full = "\(effectivePrefix)-\(uuid)"
        return full.count <= 64 ? full : String(full.prefix(64))
    }
}

// MARK: - Key sources and the relay weights lookup

extension OHTTPTransport {
    /// Test-only: replaces the core's order of key sources, given the relay list.
    @TaskLocal static var keySourcesForTesting: (@Sendable ([String]) -> [String])?

    /// Test-only: replaces the core's answer to "which relays to ask for the relay weights object alone".
    @TaskLocal static var relayWeightsSourcesForTesting: (@Sendable () -> [String])?

    /// Test-only: replaces the core's taking of the relay weights object of an envelope.
    @TaskLocal static var relayWeightsTakerForTesting: (@Sendable (Data) -> Bool)?

    /// The sources asked for the relay weights object alone after a key fetch, and the time each gets.
    static let maxWeightsOnlySources = 2
    static let weightsOnlySourceTimeoutMS = 2_000

    /// The relays of ``relayList()`` in the order this key fetch tries them: the core's
    /// (``OHTTPNative/keySources(for:)``: the list order, or with version 2 relay weights on its own draw among
    /// the relays above weight 0). A relay the core leaves out (an excluded one) is no source. A transport on
    /// a relay of its own keeps that relay.
    private func keySources() -> [String] {
        let (listed, configured) = relayList()
        guard configured, listed.count > 1 else { return listed }
        let ordered = Self.keySourcesForTesting.map { $0(listed) } ?? OHTTPNative.keySources(for: gatewayHost)
        return ordered.filter { listed.contains($0) }
    }

    /// After a key fetch through a relay whose envelope gave no valid relay weights object (`key`'s
    /// ``OHTTPVerifiedKey/weightsSupplied``): asks up to ``maxWeightsOnlySources`` of `sources` (the ones after
    /// the source that gave the key) for the object alone, when the core names relays for it (one is due). Each is asked for at most
    /// ``weightsOnlySourceTimeoutMS`` and half of what the key fetch has left, never while excluded or paused;
    /// its envelope is verified like any other and its key is not used. Nothing here fails the key fetch but the
    /// caller's own cancellation, and a diagnostics probe asks nothing more.
    private func lookForRelayWeights(
        after key: OHTTPVerifiedKey,
        among sources: [(String, String)],
        deadline: UInt64,
        profile: OHTTPProfileInfo
    ) async throws {
        // Decided by the fetched envelope itself: one that gave a valid object needs no lookup.
        guard !key.weightsSupplied, !sources.isEmpty, OHTTPHealthProbe.budget == nil else { return }
        let wanted = Self.relayWeightsSourcesForTesting.map { $0() }
            ?? OHTTPNative.relayWeightsSources(for: gatewayHost, now: testNow ?? Date())
        var asked = 0
        for (relay, signedURL) in sources where wanted.contains(relay) {
            guard asked < Self.maxWeightsOnlySources else { break }
            guard await relayPauseRemaining(relay: relay) == nil else { continue }
            // Read and checked last, after every wait, right before the fetch.
            try Task.checkCancellation()
            let now = DispatchTime.now().uptimeNanoseconds
            guard deadline > now else { break }
            guard OHTTPNative.relayPermitted(relay, for: gatewayHost) else { continue }
            asked += 1
            let timeoutMS = min(Int((deadline - now) / 1_000_000) / 2, Self.weightsOnlySourceTimeoutMS)
            guard timeoutMS > 0 else { break }
            // An auxiliary fetch: no evidence about the route of the request that needed the key.
            let envelope = try? await OHTTPHealthTraffic.$current.withValue(nil) {
                try await httpGet(url: signedURL, relay: relay, timeoutMS: timeoutMS, profile: profile)
            }
            guard let envelope else { continue }
            let taken: Bool
            if let taker = Self.relayWeightsTakerForTesting {
                taken = taker(envelope)
            } else {
                taken = await OHTTPNative.takeRelayWeightsOffExecutor(
                    gatewayHost: gatewayHost,
                    envelope: envelope,
                    now: testNow ?? Date()
                )
            }
            if taken { break }
        }
        // A caller cancelled while the lookup ran gets no key.
        try Task.checkCancellation()
    }

    /// The gateway key in `envelope`, verified at `now`: by the test verifier when the transport has one, else
    /// by the core, off this actor's executor (``OHTTPNative/verifyKeyConfigOffExecutor(gatewayHost:envelope:now:)``).
    private func verifiedKey(in envelope: Data, now: Date) async throws -> OHTTPVerifiedKey {
        if let testKeyVerifier {
            return try testKeyVerifier(envelope, now)
        }
        return try await OHTTPNative.verifyKeyConfigOffExecutor(gatewayHost: gatewayHost, envelope: envelope, now: now)
    }
}

extension OHTTPTransport {
    /// The DNS source of a network that requires the version 2 envelope: through each resolver in turn, the
    /// manifest, then the parts it names, assembled by the core (integrity only) and verified like an envelope from
    /// the relay (the same verifier, budget and anti-rollback state). The version 1 record is never read for such a
    /// network. When every resolver fails, `relayError` is thrown.
    private func fetchKeyConfigV2FromDNS(relayError: Error) async throws -> OHTTPVerifiedKey {
        for index in 0..<OHTTPNative.dohResolverCount() {
            try OHTTPHealthProbe.budget?.check()
            do {
                // One deadline per resolver: the manifest and every part share the key-fetch time.
                let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(max(0, keyFetchTimeoutMS)) * 1_000_000
                let remainingMS = { () throws -> Int in
                    let now = DispatchTime.now().uptimeNanoseconds
                    let left = deadline > now ? Int((deadline - now) / 1_000_000) : 0
                    guard left > 0 else {
                        throw OHTTPError.transportError("DoH resolver did not answer in time")
                    }
                    return left
                }
                let manifestURL = try OHTTPNative.dohV2ManifestURL(resolver: index, gatewayHost: gatewayHost)
                let manifest = try await httpGetForDNS(url: manifestURL, timeoutMS: try remainingMS())
                var parts: [Data] = []
                for url in try OHTTPNative.dohV2PartURLs(resolver: index, gatewayHost: gatewayHost, manifest: manifest) {
                    parts.append(try await httpGetForDNS(url: url, timeoutMS: try remainingMS()))
                }
                let envelope = try OHTTPNative.dohV2Assemble(gatewayHost: gatewayHost, manifest: manifest, parts: parts)
                let verified = try await verifiedKey(in: envelope, now: testNow ?? Date())
                try checkNetworkBinding(of: verified)
                return verified
            } catch {
                if error is CancellationError || (error as? OHTTPError)?.endsTheKeyFetch == true { throw error }
                try OHTTPHealthProbe.budget?.check()
                continue
            }
        }
        throw relayError
    }

    /// Performs one OHTTP call: `roundTripOnce`, and once more (sealed afresh) when the gateway refused the
    /// request as stale, an inner 400 with `ohttp-freshness: rejected` ("Request freshness" in the ZIP).
    /// That response carried the gateway clock, which the native core has already learned, so the second
    /// attempt is stamped right even on a device whose clock is off. Never more than one such retry.
    nonisolated func roundTrip(request: OHTTPRequest, timeoutMS: Int) async throws -> OHTTPResponse {
        let health = OHTTPHealthTraffic(route: healthRoute, request: request)
        do {
            // One suite for every attempt of the call (the retry after a freshness refusal included).
            let response = try await OHTTPSuitePin.$current.withValue(OHTTPSuitePin()) {
                try await OHTTPHealthTraffic.$current.withValue(health) {
                    try await Self.withFreshnessRetry {
                        try await self.roundTripOnce(request: request, timeoutMS: timeoutMS, health: health)
                    }
                }
            }
            health.received(response, stage: .complete)
            return response
        } catch {
            health.failed(error)
            throw error
        }
    }

    /// Runs `attempt`, and once more when its answer is the gateway's freshness refusal. A second refusal
    /// is returned as it is.
    static func withFreshnessRetry(
        _ attempt: () async throws -> OHTTPResponse
    ) async throws -> OHTTPResponse {
        let first = try await attempt()
        guard first.isFreshnessRefusal else {
            return first
        }
        return try await attempt()
    }
}

// MARK: - Bounded reading of the relay's answers

extension OHTTPTransport {
    /// Holds the generation until Foundation has registered the request, even across async setup.
    static func withSessionForSetup<Result>(
        _ session: URLSession?,
        operation: (URLSession) async throws -> Result
    ) async throws -> Result {
        if let session { return try await operation(session) }
        let lease = sessionBox.acquire()
        defer { lease.release() }
        try await beforeSessionSetupForTesting?()
        try Task.checkCancellation()
        return try await operation(lease.session)
    }

    /// Reads response data with a size bound, enforcing the limit while reading. ZIP MUST requirement
    /// for OHTTP relay responses: abort as soon as the limit is exceeded. Streams the body with
    /// `session.bytes(for:)` and counts it, rejecting early if `expectedContentLength > maxBytes`.
    /// A non-2xx answer (an error page) is read up to ``maxErrorBodyBytes`` at most, whatever `maxBytes`:
    /// the read stops there and the answer is returned with the body read so far, its status and headers
    /// intact, so that it is reported by its status (see ``bodyBound(for:maxBytes:)``).
    ///
    /// - Parameters:
    ///   - request: The URL request to execute
    ///   - maxBytes: Maximum allowed response size in bytes
    ///   - session: An injected URLSession, or nil to lease the rotating relay session
    /// - Returns: The response data and URLResponse
    /// - Throws: `OHTTPError.responseTooLarge` if a 2xx response exceeds maxBytes, or transport errors
    static func boundedData(
        for request: URLRequest,
        maxBytes: Int,
        session: URLSession? = nil
    ) async throws -> (Data, URLResponse) {
        let (bytes, response) = try await withSessionForSetup(session) { session in
            try OHTTPHealthProbe.budget?.beginNetworkAttempt()
            return try await session.bytes(for: oneShotBody(request))
        }
        if let response = response as? HTTPURLResponse {
            OHTTPHealthTraffic.current?.outerResponse(status: response.statusCode, retryAfter: response.value(forHTTPHeaderField: "Retry-After"))
        }
        let bound = bodyBound(for: response, maxBytes: maxBytes)

        // Reject early if Content-Length header exceeds the limit
        // `expectedContentLength` is -1 when the length is unknown.
        let expectedLength = response.expectedContentLength
        if expectedLength > Int64(bound.maxBytes), !bound.truncates {
            bytes.task.cancel()
            throw OHTTPError.responseTooLarge(
                "Response Content-Length (\(expectedLength) bytes) exceeds limit (\(bound.maxBytes) bytes)"
            )
        }

        var accumulated = Data()
        if expectedLength > 0 {
            accumulated.reserveCapacity(Int(min(expectedLength, Int64(bound.maxBytes))))
        }

        for try await byte in bytes {
            accumulated.append(byte)
            if accumulated.count > bound.maxBytes {
                bytes.task.cancel()
                guard bound.truncates else {
                    throw OHTTPError.responseTooLarge(
                        "Response size (\(accumulated.count) bytes) exceeded limit (\(bound.maxBytes) bytes)"
                    )
                }
                accumulated.removeLast()
                break
            }
        }

        return (accumulated, response)
    }

    /// Reads the relay's answer with both a size bound and a per-exchange deadline (100s).
    /// The deadline is enforced by cancelling the task; it applies to the whole exchange, not
    /// idle time between bytes. Use this for non-streaming exchanges only. Streaming exchanges
    /// (mempool long poll, SSE) must not have a resource deadline.
    ///
    /// - Parameters:
    ///   - request: The URL request to execute
    ///   - maxBytes: Maximum allowed response size in bytes
    ///   - session: An injected URLSession, or nil to lease the rotating relay session
    /// - Returns: The response data and URLResponse
    /// - Throws: `OHTTPError.responseTooLarge` if a 2xx response exceeds maxBytes, `OHTTPError.transportError` if deadline exceeded, or other transport errors
    static func boundedDataWithDeadline(
        for request: URLRequest,
        maxBytes: Int,
        session: URLSession? = nil,
        deadlineSeconds: TimeInterval = 100
    ) async throws -> (Data, URLResponse) {
        return try await withThrowingTaskGroup(of: (Data, URLResponse).self) { group in
            group.addTask {
                try await boundedData(for: request, maxBytes: maxBytes, session: session)
            }

            group.addTask {
                try await Task.sleep(nanoseconds: UInt64(deadlineSeconds * 1_000_000_000))
                if OHTTPHealthTraffic.current?.failure == nil {
                    OHTTPHealthTraffic.current?.classify(.transportUnavailable)
                }
                OHTTPCallerDeadline.current?.expire()
                throw OHTTPError.transportError("Exchange deadline exceeded (\(Int(deadlineSeconds))s)")
            }

            let result = try await group.next()!
            group.cancelAll()
            return result
        }
    }

    /// The bound on one answer's body. For a 2xx: `maxBytes`, the call's ceiling, past which the read
    /// fails as `responseTooLarge`. For anything else: ``maxErrorBodyBytes``, fixed, past which the read
    /// stops and the answer is returned with what it has (`truncates`), its status and headers intact.
    struct BodyBound: Equatable {
        let maxBytes: Int
        let truncates: Bool
    }

    static func bodyBound(for response: URLResponse, maxBytes: Int) -> BodyBound {
        guard let status = (response as? HTTPURLResponse)?.statusCode, !(200...299).contains(status) else {
            return BodyBound(maxBytes: maxBytes, truncates: false)
        }
        return BodyBound(maxBytes: maxErrorBodyBytes, truncates: true)
    }

    /// `request` with its body as a stream the session cannot rewind: with no replacement stream on offer
    /// (`needNewBodyStream` answers nil), URLSession fails the task rather than repeat the body on its
    /// own, for example on a reused connection that turns out to be closed.
    static func oneShotBody(_ request: URLRequest) -> URLRequest {
        guard let body = request.httpBody else { return request }
        var streamed = request
        streamed.httpBody = nil
        streamed.httpBodyStream = InputStream(data: body)
        streamed.setValue(String(body.count), forHTTPHeaderField: "Content-Length")
        return streamed
    }

    /// How much of the pause of `relay` (default ``relayURL``) is left, capped at ``maxRetryAfter``; nil when
    /// none runs.
    func relayPauseRemaining(relay: String? = nil) async -> TimeInterval? {
        guard let deadline = await keyCache.backoffDeadline(for: backoffKey(for: relay ?? relayURL)) else { return nil }
        let remaining = min(deadline.timeIntervalSinceNow, Self.maxRetryAfter)
        return remaining > 0 ? remaining : nil
    }
}

extension OHTTPTransport {
    /// Key preparation owns only its terminal failure; a usable key alone cannot prove route recovery.
    func prepareKeyConfig() async throws {
        let ticket = OHTTPHealthCenter.shared.begin(route: healthRoute, scope: .route)
        let traffic = OHTTPHealthTraffic(ticket: ticket)
        try await OHTTPHealthTraffic.$current.withValue(traffic) {
            do {
                _ = try await keyConfig()
            } catch {
                traffic.failed(error)
                throw error
            }
        }
    }
}

extension OHTTPTransport {
    /// Tries DNS-over-HTTPS as a fallback source when relay fetch or verification fails.
    /// Queries each resolver of the core's list in order, parses the DoH JSON
    /// response to extract the signed envelope, and verifies it.
    /// If the gateway is unknown (no DNS source), the original relay error is thrown.
    /// If all DNS resolvers fail, the original relay error is thrown (preserving its kind).
    /// The DoH request carries its own fixed headers (`httpGetForDNS`), none of the profile's relay-facing ones.
    private func fetchKeyConfigFromDNS(relayError: Error) async throws -> OHTTPVerifiedKey {
        // Check if gateway is known (has a DNS source)
        if OHTTPNative.dnsV2Required(gatewayHost: gatewayHost) { return try await fetchKeyConfigV2FromDNS(relayError: relayError) }
        guard let dohURLs = try? OHTTPNative.dohQueryURLs(gatewayHost: gatewayHost) else {
            // Unknown gateway: fail with original relay error (configuration error)
            throw relayError
        }

        for dohURL in dohURLs {
            try OHTTPHealthProbe.budget?.check()
            do {
                // Fetch DoH JSON
                let dohBody = try await httpGetForDNS(url: dohURL, timeoutMS: keyFetchTimeoutMS)

                // Parse envelope from DoH JSON
                guard let envelope = try? OHTTPNative.envelopeFromDohJSON(dohBody: dohBody, gatewayHost: gatewayHost) else {
                    continue
                }

                // Verify envelope (same path as relay)
                let verified = try await verifiedKey(in: envelope, now: testNow ?? Date())

                try checkNetworkBinding(of: verified)
                return verified
            } catch {
                if error is CancellationError || (error as? OHTTPError)?.endsTheKeyFetch == true { throw error }
                try OHTTPHealthProbe.budget?.check()
                continue
            }
        }

        // All DNS resolvers failed: throw original relay error, preserving its kind
        throw relayError
    }

    /// The URL of the key configuration of `gatewayHost` behind `relay` (the version 2 envelope's when the gateway's
    /// network requires it), checked to be https before any network call.
    private static func signedConfigURL(of relay: String, gatewayHost: String) throws -> String {
        guard relay.lowercased().hasPrefix("https://") else {
            throw OHTTPError.transportError("OHTTP endpoints must use https: \(relay)")
        }
        let signedURL = try OHTTPNative.keyConfigURL(gatewayHost: gatewayHost, relayURL: relay)
        guard signedURL.lowercased().hasPrefix("https://") else {
            throw OHTTPError.transportError("OHTTP endpoints must use https: \(signedURL)")
        }
        guard let signedURLObj = URL(string: signedURL), let host = signedURLObj.host, !host.isEmpty else {
            throw OHTTPError.transportError("Invalid URL: \(signedURL)")
        }
        return signedURL
    }

    /// The error of a request refused with an outer 400 or 422, which is not sent again.
    static func keyConfigRefusal(status: Int) -> OHTTPError {
        OHTTPError.httpStatusError(
            statusCode: status,
            message: "Relay/gateway returned HTTP \(status): the key configuration is fetched afresh for the next request"
        )
    }

    /// Whether the outer `status` refuses the key configuration the request was sealed to (400 or 422, the
    /// core's `RefetchKeyConfig`), known from the status alone, before any of the answer's body.
    static func isKeyConfigRefusal(_ status: Int?) -> Bool {
        status == 400 || status == 422
    }

    /// Drops `key`, which a refused request (an outer 400 or 422) was sealed to, from the cache, so that the next
    /// request fetches the key configuration afresh. A newer key that another request cached meanwhile stays.
    func dropKeyConfig(_ key: OHTTPVerifiedKey) async {
        await keyCache.drop(key, for: cacheKey)
    }

    /// The share of the key-fetch time `totalMS` that the stable relay of a list gets: half of it, at least 3 s
    /// (or all of a shorter time) and at most 10 s.
    static func stableRelayKeyFetchTimeoutMS(of totalMS: Int) -> Int {
        min(max(totalMS / 2, min(totalMS, 3000)), 10000)
    }

    /// Sends the relay POST `request`, already cut to any budget (``budgeted(_:)``), as the post `sent`, and
    /// returns the answer, whose outcome the caller reports once it is classified. A failure of the send is
    /// reported here.
    private func httpPost(_ request: URLRequest, sent: OHTTPRelayAttempt) async throws -> (Data, HTTPURLResponse) {
        let answer = try await sent.post(request, maxBytes: Self.maxRelayResponseBytes, using: httpSender)
        let response = answer.1
        await noteRelayAnswer(status: response.statusCode, retryAfter: response.value(forHTTPHeaderField: "Retry-After"), relay: sent.relay.url)
        return answer
    }

    /// The back-off entry of `relay` and this transport's sender kind in ``keyCache``.
    func backoffKey(for relay: String) -> String {
        "\(relay)|\(viaTor ? "tor" : "direct")"
    }
}

extension OHTTPTransport {
    /// `request` with its timeout cut to what the submission or probe budget leaves, if one runs; throws when the
    /// budget is spent.
    static func budgeted(_ request: URLRequest) throws -> URLRequest {
        var request = request
        if let budget = SubmissionBudget.current {
            request.timeoutInterval = min(request.timeoutInterval, Double(try budget.remainingMilliseconds()) / 1000)
        }
        if let budget = OHTTPHealthProbe.budget {
            request.timeoutInterval = Double(try budget.remainingMilliseconds()) / 1000
        }
        return request
    }

    /// The time a post of `request` has to complete, after any budget; zero when the budget is spent.
    static func attemptTimeout(_ request: URLRequest) -> TimeInterval {
        (try? budgeted(request).timeoutInterval) ?? 0
    }

    /// The relays of this transport's gateway in configuration order, ``relayURL`` first, and whether they are the
    /// installed configuration's. They are while ``relayURL`` is that configuration's stable relay of
    /// ``gatewayHost``; otherwise (a transport made for a relay of its own) ``relayURL`` is the only one.
    func relayList() -> (urls: [String], configured: Bool) {
        let configured = OHTTPNative.relayURLs(for: gatewayHost)
        guard configured.first == relayURL else { return ([relayURL], false) }
        return (configured, true)
    }

    /// Test-only: runs whenever the core's selector is asked for a relay.
    @TaskLocal static var onRelayChoiceForTesting: (@Sendable () -> Void)?

    /// Test-only: replaces the core's choice (given the paused relays) with its answer.
    @TaskLocal static var relayChoiceForTesting: (@Sendable ([String]) -> (url: String, probe: UInt64)?)?

    /// Test-only: sees each report to the core's selector, with the relay and the probe token it carries.
    @TaskLocal static var onRelayReportForTesting: (@Sendable (OHTTPRelayReport, String, UInt64) -> Void)?

    /// The relay of one post: the core's choice for this post alone, among the relays this transport can send
    /// to now. The relays it keeps paused after a 429 (its own back-off, per relay and sender kind) are
    /// excluded from the choice (`choose_relay_for_where`), so that the relay chosen is one the post goes to.
    /// With every relay paused the post fails as that 429, without sending.
    ///
    /// The core's choice may make this post the probe of a relay whose hold just ended, so it is asked for only
    /// once nothing local stands in the way of sending: a spent budget fails first, and a paused relay is never
    /// chosen. When no relay can take the post now (every one left has its probe out), it fails without sending.
    func relayForPost() async throws -> OHTTPRelayPost {
        let (relays, configured) = relayList()
        guard configured, relays.count > 1 else {
            try await checkRelayBackoff(relay: relayURL)
            // The one relay of a network is not a choice of the core, so its exclusion is checked here.
            if configured, !OHTTPNative.relayPermitted(relayURL, for: gatewayHost) {
                throw OHTTPError.transportError("The OHTTP relay of the network is excluded now: not sent")
            }
            return OHTTPRelayPost(url: relayURL, reports: configured)
        }
        var paused: [String] = []
        for relay in relays where await relayPauseRemaining(relay: relay) != nil {
            paused.append(relay)
        }
        if paused.count == relays.count {
            try await checkRelayBackoff(relay: relays[0])
        }
        // Checked last before the choice, after every wait. What can still fail after the choice without
        // sending is the relay POST's construction (a valid configured https URL and the core's cached profile,
        // both used by this request's key fetch already) and a budget spent in between: the probe such a choice
        // took is then left out until the core's probe window ends.
        _ = try Self.budgeted(URLRequest(url: URL(fileURLWithPath: "/")))
        Self.onRelayChoiceForTesting?()
        let chosen = Self.relayChoiceForTesting.map { $0(paused) }
            ?? OHTTPNative.chooseRelay(for: gatewayHost, excluding: paused)
        guard let choice = chosen, relays.contains(choice.url) else {
            throw OHTTPError.transportError("No OHTTP relay can take the request now: not sent")
        }
        return OHTTPRelayPost(url: choice.url, reports: configured, probe: choice.probe)
    }
}

/// The relay one post goes to.
struct OHTTPRelayPost: Equatable, Sendable {
    let url: String
    /// Whether ``url`` is a relay of the installed configuration, whose outcomes the core's relay selector is told.
    let reports: Bool
    /// The probe token the core's choice gave with ``url`` (0 for a post that is no probe, and for a relay the
    /// core did not choose), passed back unchanged with the post's report.
    var probe: UInt64 = 0
}

/// What a post's report to the core's relay selector says.
enum OHTTPRelayReport: Equatable, Sendable {
    case success
    case failure
    case answered
}

/// One post through a relay, sent at ``sentAt`` (a reading of the core's relay clock): reports its outcome to the
/// core's relay selector, which holds a failing relay out of the choice where its list has another relay.
/// Reporting never sends anything again.
struct OHTTPRelayAttempt: Sendable {
    let relay: OHTTPRelayPost
    let sentAt: UInt64
    /// The time the post had to complete, after any submission or probe budget.
    let timeout: TimeInterval

    /// The shortest wait whose timeout counts against the relay: a shorter one is the caller's own deadline.
    static let minimumRelayTimeout: TimeInterval = 5

    /// The sealed answer completed.
    func succeeded() {
        guard relay.reports else { return }
        OHTTPTransport.onRelayReportForTesting?(.success, relay.url, relay.probe)
        OHTTPNative.noteRelaySuccess(relay.url, sentAt: sentAt, probe: relay.probe)
    }

    /// The relay delivered the gateway's refusal: neutral, it ends the relay's probe.
    func answered() {
        guard relay.reports else { return }
        OHTTPTransport.onRelayReportForTesting?(.answered, relay.url, relay.probe)
        OHTTPNative.noteRelayAnswered(relay.url, probe: relay.probe)
    }

    /// The relay failed this post in a way another relay may not.
    func failed() {
        guard relay.reports else { return }
        OHTTPTransport.onRelayReportForTesting?(.failure, relay.url, relay.probe)
        OHTTPNative.noteRelayFailure(relay.url, sentAt: sentAt, probe: relay.probe)
    }

    /// The post, or the read or the opening of its answer, failed with `error`.
    func failed(with error: Error, callerDeadline: Bool = false) {
        if Self.isRelayFailure(error, timeout: timeout, callerDeadline: callerDeadline) { failed() }
    }

    /// Reports what the relay's whole answer came to.
    func report(_ completed: OHTTPCompleted) {
        switch completed {
        case .response:
            succeeded()
        case .refused(let status, _), .refetchKeyConfig(let status):
            if OHTTPNative.relayStatusFailsOver(status) {
                failed()
            } else if OHTTPNative.relayStatusAnswered(status) {
                answered()
            }
        case .wrongMediaType:
            failed()
        }
    }

    /// Reports the end of a sealed answer read as it arrives: nil when it completed.
    func ended(with error: Error?) {
        guard let error else { return succeeded() }
        failed(with: error)
    }

    /// Sends `request` with `sender` and reports a failure of the send. Whether the caller's own exchange deadline
    /// ended it is known from ``OHTTPCallerDeadline``, not from the error, which stays what the sender threw.
    func post(
        _ request: URLRequest,
        maxBytes: Int,
        using sender: OHTTPTransport.HTTPSender
    ) async throws -> (Data, HTTPURLResponse) {
        let deadline = OHTTPCallerDeadline()
        do {
            return try await OHTTPCallerDeadline.$current.withValue(deadline) {
                try await sender(request, maxBytes)
            }
        } catch {
            failed(with: error, callerDeadline: deadline.expired)
            throw error
        }
    }

    /// Whether `error` counts against the relay: not a cancellation, a size limit, a local configuration
    /// failure, the caller's own exchange deadline (`callerDeadline`, see ``OHTTPCallerDeadline``), or a timeout of
    /// a wait shorter than ``minimumRelayTimeout`` (the caller's deadline, not the relay's).
    /// A timeout is the URL loading system's, or the deadline of the native sender over Tor.
    static func isRelayFailure(_ error: Error, timeout: TimeInterval, callerDeadline: Bool = false) -> Bool {
        if error is CancellationError { return false }
        if let error = error as? OHTTPNativeHTTPFailure {
            switch error.kind {
            case 1: return timeout >= minimumRelayTimeout
            case 3, 4: return false
            default: return true
            }
        }
        if let error = error as? URLError {
            switch error.code {
            case .cancelled: return false
            case .timedOut: return timeout >= minimumRelayTimeout
            default: return true
            }
        }
        if let error = error as? OHTTPError {
            switch error {
            case .responseTooLarge, .requestTooLarge: return false
            case .transportError where callerDeadline: return false
            case .httpStatusError(let status, _): return OHTTPNative.relayStatusFailsOver(status)
            default: return true
            }
        }
        return true
    }
}

private extension OHTTPTransport {
    func send(_ request: URLRequest, maxBytes: Int) async throws -> (Data, HTTPURLResponse) {
        try await httpSender(try Self.budgeted(request), maxBytes)
    }
}

/// Whether the caller's own deadline for one exchange has run out: `boundedDataWithDeadline` sets it, on the
/// instance the post in progress put in ``current``, when its deadline ends the exchange. The error it throws is
/// the same `transportError` as ever; this is what tells the relay's own failure from the caller's deadline.
final class OHTTPCallerDeadline: Sendable {
    @TaskLocal static var current: OHTTPCallerDeadline?
    private let flag = OSAllocatedUnfairLock(initialState: false)

    func expire() { flag.withLock { $0 = true } }
    var expired: Bool { flag.withLock { $0 } }
}
