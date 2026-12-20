//
//  OHTTPNative.swift
//  ZODLSwiftWalletSDK
//
//  Swift side of the shared OHTTP client core (`zodl-ohttp-client`, profile 2 = iOS), reached through
//  the `zcashlc_ohttp_*` C functions. The core owns everything that is protocol: the signed
//  key-configuration envelope and the key selection, the Binary HTTP codec, HPKE sealing, the
//  classification of the relay's answer and the opening of the sealed response. The transport keeps the
//  I/O (URLSession or Tor), the key cache and the retry loop.
//

import Foundation
import libzcashlc

/// The gateway's key, once the envelope it came in has been verified.
struct OHTTPVerifiedKey: Equatable {
    /// The length of ``bytes`` for the classic suite.
    static let byteCount = 33
    /// The length of ``bytes`` for the post-quantum hybrid suite (MLKEM1024-P384).
    static let hybridByteCount = 1668

    /// The key's configuration as the core encodes it: `key_id || X25519 public key` (``byteCount``) for the
    /// classic suite, `kem_id || key_id || public key` (``hybridByteCount``) for the hybrid one. Public data,
    /// kept by the transport next to ``notAfter``.
    let bytes: Data
    /// The end of the envelope's validity, in Unix seconds.
    let notAfter: UInt64
    /// Whether the envelope was checked for the testnet gateway.
    let isTestnet: Bool
    /// The KEM id of the key's suite (``OHTTPSuitePin/classic``, ``OHTTPSuitePin/hybrid``), 0 when not known.
    var suite: UInt16 = 0
    /// Whether the envelope gave a version 2 relay weights object that was taken (or is the one held). A key
    /// fetch whose envelope gave none looks for the object alone through other relays, while one is due.
    var weightsSupplied = false
}

/// The client's own request headers and key-cache rules, as the core's iOS profile sets them.
struct OHTTPProfileInfo {
    /// Headers of the post of a sealed request, without a trace id.
    let postHeaders: [(name: String, value: String)]
    /// Headers of the fetch of the signed key configuration, without a trace id.
    let keyFetchHeaders: [(name: String, value: String)]
    /// Seconds before `not_after` from which a cached key is no longer used.
    let cacheRefreshMarginSecs: UInt64
    /// Whether the cached key is dropped before the fetch that replaces it.
    let dropBeforeRefetch: Bool
    /// Whether the key-configuration fetch carries the trace id as the post does.
    let traceOnKeyFetch: Bool

    /// Whether `key` may still be sealed to at `now`.
    func isFresh(_ key: OHTTPVerifiedKey, at now: Date) -> Bool {
        now.timeIntervalSince1970 + Double(cacheRefreshMarginSecs) < Double(key.notAfter)
    }
}

/// What the relay's answer came to, as ``OHTTPPendingResponse/complete(status:contentType:body:attempt:)``
/// reports it.
enum OHTTPCompleted {
    /// The sealed answer opened: the backend's response.
    case response(OHTTPResponse)
    /// An outer 400 or 422: the gateway may not know the key configuration. The cached one is dropped so that
    /// the next request fetches it afresh; this request fails with `status` and is never posted again, since
    /// an outer status, which anything between the client and the gateway can write, does not prove that it
    /// did not run.
    case refetchKeyConfig(status: Int)
    /// The relay or the gateway refused the request.
    case refused(status: Int, detail: String)
    /// A success status not labelled `message/ohttp-chunked-res`.
    case wrongMediaType(contentType: String)
}

enum OHTTPNative {
    /// `ClientProfile::IOS` of the shared core.
    static let profile: UInt32 = 2

    /// Installs `mainnet` and `testnet` in the shared core, which checks every value and keeps a copy; nil turns
    /// OHTTP off for that network.
    ///
    /// - Throws: ``ZcashError/ohttpConfigurationInvalid(_:)`` with the core's message, which names the network, the
    ///   field and the rule, never the value. The configuration installed before stays.
    static func configure(mainnet: OHTTPNetworkConfiguration?, testnet: OHTTPNetworkConfiguration?) throws {
        let installed = withNativeConfiguration(of: mainnet) { mainnetConfiguration in
            withNativeConfiguration(of: testnet) { testnetConfiguration in
                zcashlc_ohttp_configure_v2(mainnetConfiguration, testnetConfiguration)
            }
        }
        guard installed else {
            throw ZcashError.ohttpConfigurationInvalid(lastErrorMessage(fallback: "The OHTTP configuration was refused"))
        }
    }

    /// Calls `body` with `network` laid out as `zcashlc_ohttp_configure_v2` takes it, or with null for nil. The
    /// pointers are valid only during the call.
    private static func withNativeConfiguration<R>(
        of network: OHTTPNetworkConfiguration?,
        _ body: (UnsafePointer<FfiOhttpNetworkConfigV2>?) -> R
    ) -> R {
        guard let network else {
            return body(nil)
        }
        let gatewayHost = Array(network.gatewayHost.utf8)
        let relayURL = Array(network.relayURL.utf8)
        let keysDNSName = Array(network.keysDNSName.utf8)
        let signingPublicKey = Array(network.signingPublicKey.utf8)
        let relayWeightsPublicKey = Array(network.relayWeightsPublicKey.utf8)
        return gatewayHost.withUnsafeBufferPointer { gatewayHostBytes in
            relayURL.withUnsafeBufferPointer { relayURLBytes in
                keysDNSName.withUnsafeBufferPointer { keysDNSNameBytes in
                    signingPublicKey.withUnsafeBufferPointer { signingPublicKeyBytes in
                        relayWeightsPublicKey.withUnsafeBufferPointer { relayWeightsPublicKeyBytes in
                            let configuration = FfiOhttpNetworkConfigV2(
                                gateway_host: gatewayHostBytes.baseAddress,
                                gateway_host_len: UInt(gatewayHostBytes.count),
                                relay_url: relayURLBytes.baseAddress,
                                relay_url_len: UInt(relayURLBytes.count),
                                keys_dns_name: keysDNSNameBytes.baseAddress,
                                keys_dns_name_len: UInt(keysDNSNameBytes.count),
                                signing_pubkey: signingPublicKeyBytes.baseAddress,
                                signing_pubkey_len: UInt(signingPublicKeyBytes.count),
                                relay_weights_pubkey: relayWeightsPublicKeyBytes.baseAddress,
                                relay_weights_pubkey_len: UInt(relayWeightsPublicKeyBytes.count)
                            )
                            return withUnsafePointer(to: configuration) { body($0) }
                        }
                    }
                }
            }
        }
    }

    /// The id of the relay weights block in force for `network`, or "" for the app's own (equal) shares: no relay
    /// weights key, no valid block held, or OHTTP off for the network.
    static func relayWeightsBlockID(for network: NetworkType) -> String {
        guard let result = zcashlc_ohttp_relay_weights_block_id(network == .testnet) else {
            return ""
        }
        defer { zcashlc_string_free(result) }
        return String(cString: result)
    }

    /// The gateway host the installed configuration has for `network`, or nil when OHTTP is off for it.
    static func gatewayHost(for network: NetworkType) -> String? {
        guard let result = zcashlc_ohttp_gateway_host(network == .testnet) else {
            return nil
        }
        defer { zcashlc_string_free(result) }
        return String(cString: result)
    }

    /// Verifies the signed key-configuration `envelope` fetched for `gatewayHost` and selects the gateway's
    /// key out of it. The network, and so the installed signing key the envelope is checked against, follows
    /// from the host.
    static func verifyKeyConfig(gatewayHost: String, envelope: Data, now: Date) throws -> OHTTPVerifiedKey {
        let seconds = UInt64(max(0, now.timeIntervalSince1970))
        let host = Array(gatewayHost.utf8)
        let result: UnsafeMutablePointer<OhttpKey>? = host.withUnsafeBufferPointer { hostBuffer in
            envelope.withUnsafeBytes { (json: UnsafeRawBufferPointer) -> UnsafeMutablePointer<OhttpKey>? in
                zcashlc_ohttp_verify_key_config(
                    profile,
                    hostBuffer.baseAddress,
                    UInt(hostBuffer.count),
                    json.bindMemory(to: UInt8.self).baseAddress,
                    UInt(json.count),
                    seconds
                )
            }
        }
        guard let result else {
            let message = lastErrorMessage(fallback: "OHTTP key configuration could not be verified")
            throw message.hasPrefix(OHTTPError.envelopeStatePrefix)
                ? OHTTPError.envelopeStateError(message)
                : OHTTPError.keyConfigError(message)
        }
        defer { zcashlc_free_ohttp_key(result) }

        let key = result.pointee
        return OHTTPVerifiedKey(
            bytes: copyBytes(key.key, key.key_len),
            notAfter: key.not_after,
            isTestnet: key.network == 1,
            suite: key.suite,
            weightsSupplied: key.weights_supplied
        )
    }

    /// Encodes `request` as Binary HTTP and seals it to `key`, with a fresh ephemeral key. Call it again for
    /// every attempt, a retry included: the gateway answers a repeated nonce with 409.
    ///
    /// The returned ``OHTTPPendingResponse`` is what opens the answer to this request, and no other. `pin` (by
    /// default the call's, ``OHTTPSuitePin/current``) holds the suite of the call's earlier attempts: a later
    /// attempt is sealed under the same suite or not at all, and the suite of this sealing is recorded in it.
    static func encapsulate(
        key: OHTTPVerifiedKey,
        request: OHTTPRequest,
        pin: OHTTPSuitePin? = OHTTPSuitePin.current
    ) throws -> (body: Data, pending: OHTTPPendingResponse) {
        guard key.bytes.count == OHTTPVerifiedKey.byteCount || key.bytes.count == OHTTPVerifiedKey.hybridByteCount else {
            throw OHTTPError.keyConfigError("Malformed OHTTP gateway key")
        }
        let pinnedSuite = pin?.suite ?? OHTTPSuitePin.unpinned
        let parts = try request.nativeBytes()

        // The control data and the header list share one buffer, so that the call needs three pinned
        // regions rather than seven.
        var head = Data()
        var offsets: [Int] = []
        for part in [parts.method, parts.scheme, parts.authority, parts.path, parts.headers] {
            offsets.append(head.count)
            head.append(part)
        }
        let lengths = [parts.method, parts.scheme, parts.authority, parts.path, parts.headers].map { UInt($0.count) }

        let sealed: UnsafeMutablePointer<OhttpSealed>? = key.bytes.withUnsafeBytes { (keyBuffer: UnsafeRawBufferPointer) -> UnsafeMutablePointer<OhttpSealed>? in
            head.withUnsafeBytes { (headBuffer: UnsafeRawBufferPointer) -> UnsafeMutablePointer<OhttpSealed>? in
                request.body.withUnsafeBytes { (bodyBuffer: UnsafeRawBufferPointer) -> UnsafeMutablePointer<OhttpSealed>? in
                    let base = headBuffer.bindMemory(to: UInt8.self).baseAddress
                    return zcashlc_ohttp_encapsulate(
                        profile,
                        keyBuffer.bindMemory(to: UInt8.self).baseAddress,
                        UInt(keyBuffer.count),
                        base?.advanced(by: offsets[0]), lengths[0],
                        base?.advanced(by: offsets[1]), lengths[1],
                        base?.advanced(by: offsets[2]), lengths[2],
                        base?.advanced(by: offsets[3]), lengths[3],
                        base?.advanced(by: offsets[4]), lengths[4],
                        bodyBuffer.bindMemory(to: UInt8.self).baseAddress, UInt(bodyBuffer.count),
                        pinnedSuite,
                        key.isTestnet ? 1 : 0
                    )
                }
            }
        }
        guard let sealed else {
            let error = OHTTPError.native(lastErrorMessage(fallback: "OHTTP request could not be sealed"))
            if case .responseTooLarge(let message) = error {
                throw OHTTPError.requestTooLarge(message)
            }
            throw error
        }
        defer { zcashlc_free_ohttp_sealed(sealed) }

        // Ownership of the opener moves to the Swift wrapper: the field is cleared so that freeing the
        // sealed request below does not free it too.
        guard let opener = sealed.pointee.opener else {
            throw OHTTPError.transportError("OHTTP request was sealed without a response context")
        }
        sealed.pointee.opener = nil
        let pending = OHTTPPendingResponse(opener: opener)
        pin?.sealed(under: sealed.pointee.suite)

        return (copyBytes(sealed.pointee.body, sealed.pointee.body_len), pending)
    }

    /// Whether the relay's answer with `status` and `contentType` is a sealed response, as the core's iOS
    /// rule has it: a reader of the answer as it arrives must know before it has the body. An answer that
    /// is not goes whole to ``OHTTPPendingResponse/complete(status:contentType:body:attempt:)``.
    static func answerIsSealed(status: Int, contentType: String?, attempt: UInt32) throws -> Bool {
        guard let status16 = UInt16(exactly: status) else {
            throw OHTTPError.transportError("OHTTP outer status out of range")
        }
        let result: Int32 = withOptionalCString(contentType) {
            zcashlc_ohttp_answer_is_sealed(profile, status16, $0, attempt)
        }
        guard result >= 0 else {
            throw OHTTPError.native(lastErrorMessage(fallback: "OHTTP answer could not be classified"))
        }
        return result == 1
    }

    static func withOptionalCString<R>(_ string: String?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
        guard let string else { return body(nil) }
        return string.withCString { body($0) }
    }

    /// The URL of the signed key configuration of the relay at `relayURL`.
    static func signedConfigURL(relayURL: String) throws -> String {
        let bytes = Array(relayURL.utf8)
        let result: UnsafeMutablePointer<CChar>? = bytes.withUnsafeBufferPointer { buffer in
            zcashlc_ohttp_signed_config_url(profile, buffer.baseAddress, UInt(buffer.count))
        }
        guard let result else {
            throw OHTTPError.transportError(
                lastErrorMessage(fallback: "OHTTP signed configuration URL could not be derived")
            )
        }
        defer { zcashlc_string_free(result) }
        return String(cString: result)
    }

    /// The profile's request headers and key-cache rules. They do not change, so they are read once.
    static func profileInfo() throws -> OHTTPProfileInfo {
        try cachedProfileInfo.get()
    }

    private static let cachedProfileInfo: Result<OHTTPProfileInfo, Error> = Result { try loadProfileInfo() }

    private static func loadProfileInfo() throws -> OHTTPProfileInfo {
        guard let info = zcashlc_ohttp_profile_info(profile) else {
            throw OHTTPError.transportError(lastErrorMessage(fallback: "OHTTP profile is unavailable"))
        }
        defer { zcashlc_free_ohttp_profile_info(info) }

        let value = info.pointee
        func fields(_ pointer: UnsafeMutablePointer<UInt8>?, _ count: UInt) throws -> [(name: String, value: String)] {
            try OHTTPFieldList.unpack(copyBytes(pointer, count)).map {
                (OHTTPFieldList.latin1($0.0), OHTTPFieldList.latin1($0.1))
            }
        }
        return OHTTPProfileInfo(
            postHeaders: try fields(value.post_headers, value.post_headers_len),
            keyFetchHeaders: try fields(value.key_fetch_headers, value.key_fetch_headers_len),
            cacheRefreshMarginSecs: value.cache_refresh_margin_secs,
            dropBeforeRefetch: value.drop_before_refetch,
            traceOnKeyFetch: value.trace_on_key_fetch
        )
    }

    /// Returns the relay URL the installed configuration has for a gateway host, or nil if the host is not the
    /// gateway of a configured network. Host matching ignores ASCII case.
    static func relayURL(for gatewayHost: String) -> String? {
        let host = Array(gatewayHost.utf8)
        let result: UnsafeMutablePointer<CChar>? = host.withUnsafeBufferPointer { hostBuffer in
            zcashlc_ohttp_relay_url_for(
                hostBuffer.baseAddress,
                UInt(hostBuffer.count)
            )
        }
        guard let result else {
            return nil
        }
        defer { zcashlc_string_free(result) }
        return String(cString: result)
    }

    /// The relay to post ONE request to `gatewayHost` through, or nil if the host is not the gateway of a
    /// configured network. With a relay list this is a fresh choice on every call, each relay an equal share,
    /// a relay held out after a reported failure passed over; with one relay, that relay. Use it for one post,
    /// its `Retry-After` pause and its report only: the key configuration, its cache and the route's health
    /// belong to the stable ``relayURL(for:)``.
    static func chooseRelayURL(for gatewayHost: String) -> String? {
        let host = Array(gatewayHost.utf8)
        let result: UnsafeMutablePointer<CChar>? = host.withUnsafeBufferPointer { hostBuffer in
            zcashlc_ohttp_choose_relay_for(hostBuffer.baseAddress, UInt(hostBuffer.count))
        }
        guard let result else { return nil }
        defer { zcashlc_string_free(result) }
        return String(cString: result)
    }

    /// The relay for ONE post to `gatewayHost`, as ``chooseRelayURL(for:)``, passing over the relays in `excluded`
    /// (those the SDK cannot send to now): one of them is never returned, and never takes a probe. With it, the
    /// choice's probe token (0 for a post that is no probe): keep it with the post and pass it back, unchanged,
    /// with its report. nil when no relay can take the request now (all excluded, or every one left has its probe
    /// out): fail it locally, nothing sent.
    static func chooseRelay(for gatewayHost: String, excluding excluded: [String]) -> (url: String, probe: UInt64)? {
        let host = Array(gatewayHost.utf8)
        let list = Array(excluded.joined(separator: "\n").utf8)
        var probe: UInt64 = 0
        let result: UnsafeMutablePointer<CChar>? = host.withUnsafeBufferPointer { hostBuffer in
            list.withUnsafeBufferPointer { listBuffer in
                zcashlc_ohttp_choose_relay_for_where(
                    hostBuffer.baseAddress,
                    UInt(hostBuffer.count),
                    listBuffer.baseAddress,
                    UInt(listBuffer.count),
                    &probe
                )
            }
        }
        guard let result else { return nil }
        defer { zcashlc_string_free(result) }
        return (String(cString: result), probe)
    }

    /// Whether a request of `gatewayHost` (a post or the key configuration fetch) may go to `relayURL` now: false only
    /// for a relay that a valid version 2 relay weights object excludes, on a network with version 2 relay weights on.
    static func relayPermitted(_ relayURL: String, for gatewayHost: String) -> Bool {
        let host = Array(gatewayHost.utf8)
        let relay = Array(relayURL.utf8)
        return host.withUnsafeBufferPointer { hostBuffer in
            relay.withUnsafeBufferPointer { relayBuffer in
                zcashlc_ohttp_relay_permitted(
                    hostBuffer.baseAddress,
                    UInt(hostBuffer.count),
                    relayBuffer.baseAddress,
                    UInt(relayBuffer.count)
                )
            }
        }
    }

    /// Every relay the installed configuration has for `gatewayHost`, in configuration order, the stable
    /// ``relayURL(for:)`` first; empty if the host is not the gateway of a configured network.
    static func relayURLs(for gatewayHost: String) -> [String] {
        let host = Array(gatewayHost.utf8)
        let result: UnsafeMutablePointer<CChar>? = host.withUnsafeBufferPointer { hostBuffer in
            zcashlc_ohttp_relays_for(hostBuffer.baseAddress, UInt(hostBuffer.count))
        }
        guard let result else { return [] }
        defer { zcashlc_string_free(result) }
        return String(cString: result).split(separator: "\n").map(String.init)
    }

    /// The core's relay clock: monotonic nanoseconds, read just before a post is sent and handed back with
    /// its report (``noteRelayFailure(_:sentAt:probe:)``, ``noteRelaySuccess(_:sentAt:probe:)``).
    static func relayClockNow() -> UInt64 {
        zcashlc_ohttp_relay_clock_now()
    }

    /// Reports that the post sent through `relayURL` at `sentAt` (a ``relayClockNow()`` reading) failed in a
    /// way another relay may not; the relay is then held out of ``chooseRelayURL(for:)`` for a while where its
    /// list has another relay. Nothing is resent.
    static func noteRelayFailure(_ relayURL: String, sentAt: UInt64, probe: UInt64 = 0) {
        let bytes = Array(relayURL.utf8)
        _ = bytes.withUnsafeBufferPointer { zcashlc_ohttp_note_relay_failure_of($0.baseAddress, UInt($0.count), sentAt, probe) }
    }

    /// Reports that the post sent through `relayURL` with the probe token `probe` got the gateway's refusal, delivered
    /// (``relayStatusAnswered(_:)``): neutral, it ends the relay's probe. Nothing is resent.
    static func noteRelayAnswered(_ relayURL: String, probe: UInt64) {
        let bytes = Array(relayURL.utf8)
        _ = bytes.withUnsafeBufferPointer { zcashlc_ohttp_note_relay_answered_of($0.baseAddress, UInt($0.count), probe) }
    }

    /// Whether an outer `status` is the gateway's refusal delivered by the relay (400, 409, 413, 415, 422, 426).
    static func relayStatusAnswered(_ status: Int) -> Bool {
        guard let status16 = UInt16(exactly: status) else { return false }
        return zcashlc_ohttp_relay_status_answered(status16)
    }

    /// Reports that the sealed answer to the post sent through `relayURL` at `sentAt` completed.
    static func noteRelaySuccess(_ relayURL: String, sentAt: UInt64, probe: UInt64 = 0) {
        let bytes = Array(relayURL.utf8)
        _ = bytes.withUnsafeBufferPointer { zcashlc_ohttp_note_relay_success_of($0.baseAddress, UInt($0.count), sentAt, probe) }
    }

    /// Tells the core's relay selector that `relayURL` asked for a pause of `delay` (a 429's `Retry-After`), so
    /// that ``chooseRelayURL(for:)`` passes it over while another relay of its list is not paused.
    static func noteRelayPause(_ relayURL: String, delay: TimeInterval) {
        let bytes = Array(relayURL.utf8)
        // NaN, negative and huge delays are clamped before the conversion, which would trap on them; the core caps
        // a pause at its own maximum anyway.
        let seconds = delay.isNaN ? 0 : min(max(0, delay), 86_400)
        let milliseconds = UInt64(seconds * 1000)
        _ = bytes.withUnsafeBufferPointer { zcashlc_ohttp_note_relay_pause($0.baseAddress, UInt($0.count), milliseconds) }
    }

    /// Whether an outer `status` counts as the relay's failure (429, 5xx, a redirect, 401, 403, 404, 405, 407,
    /// 421). The request is not sent again whatever the answer.
    static func relayStatusFailsOver(_ status: Int) -> Bool {
        guard let status16 = UInt16(exactly: status) else { return false }
        return zcashlc_ohttp_relay_status_fails_over(status16)
    }

    static func copyBytes(_ pointer: UnsafeMutablePointer<UInt8>?, _ count: UInt) -> Data {
        guard let pointer, count > 0 else { return Data() }
        return Data(bytes: pointer, count: Int(count))
    }

    /// The DoH query URLs of the signed key configuration of `gatewayHost`'s network, in resolver
    /// order (Cloudflare, then Google). Only for the DNS source, after the relay source failed.
    static func dohQueryURLs(gatewayHost: String) throws -> [String] {
        let host = Array(gatewayHost.utf8)
        return try (0..<zcashlc_ohttp_doh_resolver_count()).map { index in
            let url: UnsafeMutablePointer<CChar>? = host.withUnsafeBufferPointer {
                zcashlc_ohttp_doh_query_url(index, $0.baseAddress, UInt($0.count))
            }
            guard let url else {
                throw OHTTPError.transportError(lastErrorMessage(fallback: "DoH query URL could not be built"))
            }
            defer { zcashlc_string_free(url) }
            return String(cString: url)
        }
    }

    /// The signed envelope carried by a DoH JSON response for `gatewayHost`'s network; verify it with
    /// `verifyKeyConfig` like one fetched through the relay.
    static func envelopeFromDohJSON(dohBody: Data, gatewayHost: String) throws -> Data {
        let host = Array(gatewayHost.utf8)
        var envelopeLen: UInt = 0
        let result: UnsafeMutablePointer<UInt8>? = dohBody.withUnsafeBytes { bodyBuffer in
            host.withUnsafeBufferPointer { hostBuffer in
                zcashlc_ohttp_envelope_from_doh_json(
                    bodyBuffer.bindMemory(to: UInt8.self).baseAddress,
                    UInt(bodyBuffer.count),
                    hostBuffer.baseAddress,
                    UInt(hostBuffer.count),
                    &envelopeLen
                )
            }
        }
        guard let result else {
            throw OHTTPError.transportError(lastErrorMessage(fallback: "DoH response could not be parsed"))
        }
        defer { zcashlc_ohttp_free_bytes(result, envelopeLen) }
        return Data(bytes: result, count: Int(envelopeLen))
    }
}

/// What opens the response to one sealed request, and no other: a handle to the core's single-use response
/// context. The response secret never enters Swift memory, where it could not be zeroized.
///
/// ``complete(status:contentType:body:attempt:)`` consumes it whatever the outcome, so an answer is opened once.
/// A handle whose post failed before that is released when it is deallocated.
final class OHTTPPendingResponse: @unchecked Sendable {
    private var opener: OpaquePointer?

    init(opener: OpaquePointer) {
        self.opener = opener
    }

    deinit {
        if let opener {
            zcashlc_ohttp_opener_free(opener)
        }
    }

    /// Classifies the relay's answer and, for a sealed one, opens it and decodes the Binary HTTP response.
    ///
    /// - Parameters:
    ///   - status: The outer HTTP status.
    ///   - contentType: The outer `Content-Type`, if any.
    ///   - body: The whole outer body.
    ///   - attempt: 0: a request is never posted again after ``OHTTPCompleted/refetchKeyConfig(status:)``.
    func complete(status: Int, contentType: String?, body: Data, attempt: UInt32) throws -> OHTTPCompleted {
        // Nothing has been consumed yet: a throw here leaves the handle to be released by `deinit`.
        guard let status16 = UInt16(exactly: status) else {
            throw OHTTPError.transportError("OHTTP outer status out of range")
        }
        guard let taken = opener else {
            throw OHTTPError.transportError("OHTTP response context was already used")
        }
        // The native call consumes the opener in every case, errors included.
        defer { opener = nil }

        let result: UnsafeMutablePointer<OhttpOutcome>? = Self.withOptionalCString(contentType) { typePointer in
            body.withUnsafeBytes { (bodyBuffer: UnsafeRawBufferPointer) -> UnsafeMutablePointer<OhttpOutcome>? in
                zcashlc_ohttp_complete(
                    OHTTPNative.profile,
                    taken,
                    status16,
                    typePointer,
                    bodyBuffer.bindMemory(to: UInt8.self).baseAddress,
                    UInt(bodyBuffer.count),
                    attempt
                )
            }
        }
        let decoded = zcashlc_ohttp_last_decode_outcome()
        let grpcStatus = zcashlc_ohttp_last_grpc_status()
        guard let result else {
            OHTTPHealthTraffic.current?.nativeFailure(decoded, grpcStatus: grpcStatus)
            throw OHTTPError.native(lastErrorMessage(fallback: "OHTTP response could not be opened"))
        }
        OHTTPHealthTraffic.current?.decodedHead(decoded)
        defer { zcashlc_free_ohttp_outcome(result) }

        let outcome = result.pointee
        switch outcome.kind {
        case 0:
            return .response(
                OHTTPResponse(
                    status: Int(outcome.status),
                    headers: try Self.fields(outcome.headers, outcome.headers_len),
                    body: OHTTPNative.copyBytes(outcome.body, outcome.body_len),
                    trailers: try Self.fields(outcome.trailers, outcome.trailers_len)
                )
            )
        case 1:
            return .refetchKeyConfig(status: Int(outcome.status))
        case 2:
            return .refused(status: Int(outcome.status), detail: Self.detail(outcome.detail))
        case 3:
            return .wrongMediaType(contentType: Self.detail(outcome.detail))
        default:
            throw OHTTPError.transportError("Unknown OHTTP outcome")
        }
    }

    /// A decoder of the sealed answer as it arrives, for an answer ``OHTTPNative/answerIsSealed(status:contentType:attempt:)``
    /// says is sealed. Consumes this handle whatever the outcome, as `complete` does.
    func streamDecoder() throws -> OHTTPNativeStreamDecoder {
        guard let taken = opener else {
            throw OHTTPError.transportError("OHTTP response context was already used")
        }
        opener = nil
        guard let decoder = zcashlc_ohttp_stream_decoder(taken) else {
            throw OHTTPError.native(lastErrorMessage(fallback: "OHTTP response could not be opened"))
        }
        return OHTTPNativeStreamDecoder(decoder)
    }

    static func fields(_ pointer: UnsafeMutablePointer<UInt8>?, _ count: UInt) throws -> [(String, String)] {
        try OHTTPFieldList.unpack(OHTTPNative.copyBytes(pointer, count)).map {
            (OHTTPFieldList.latin1($0.0), OHTTPFieldList.latin1($0.1))
        }
    }

    private static func detail(_ pointer: UnsafeMutablePointer<CChar>?) -> String {
        guard let pointer else { return "" }
        return String(cString: pointer)
    }

    private static func withOptionalCString<R>(_ string: String?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
        OHTTPNative.withOptionalCString(string, body)
    }

}
