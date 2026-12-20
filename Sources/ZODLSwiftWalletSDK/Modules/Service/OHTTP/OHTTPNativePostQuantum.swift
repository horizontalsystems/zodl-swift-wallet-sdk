//
//  OHTTPNativePostQuantum.swift
//  ZODLSwiftWalletSDK
//
//  The post-quantum part of the shared OHTTP client core: the suite pin of a call, the version 2
//  key-configuration envelope's URL, media type and settings, and the pool of prepared sender contexts of
//  the hybrid suite (MLKEM1024-P384).
//

import Foundation
import libzcashlc
import os

/// The suite of one OHTTP call's sealings: the first sealing sets it, and every later attempt of the same call
/// (the retry after a freshness refusal) is sealed under it or not at all.
final class OHTTPSuitePin: Sendable {
    /// No suite yet.
    static let unpinned: UInt16 = 0
    /// The classic suite, DHKEM(X25519, HKDF-SHA256).
    static let classic: UInt16 = 0x0020
    /// The post-quantum hybrid suite MLKEM1024-P384.
    static let hybrid: UInt16 = 0x0051

    /// The pin of the OHTTP call the current task runs, nil outside one.
    @TaskLocal static var current: OHTTPSuitePin?

    private let value = OSAllocatedUnfairLock(initialState: OHTTPSuitePin.unpinned)

    /// The suite the call's earlier attempts were sealed under, ``unpinned`` before the first.
    var suite: UInt16 {
        value.withLock { $0 }
    }

    /// Records the suite of a sealing (the core refuses one under another suite than the first).
    func sealed(under suite: UInt16) {
        guard suite != Self.unpinned else { return }
        value.withLock { $0 = suite }
    }
}

extension OHTTPNative {
    /// The URL the key configuration of the gateway `gatewayHost` is fetched from through the relay at
    /// `relayURL`: ``signedConfigURL(relayURL:)``, or the version 2 envelope's URL next to it when the gateway's
    /// network requires the version 2 envelope.
    static func keyConfigURL(gatewayHost: String, relayURL: String) throws -> String {
        let host = Array(gatewayHost.utf8)
        let relay = Array(relayURL.utf8)
        let result: UnsafeMutablePointer<CChar>? = host.withUnsafeBufferPointer { hostBuffer in
            relay.withUnsafeBufferPointer { relayBuffer in
                zcashlc_ohttp_key_config_url(
                    profile,
                    hostBuffer.baseAddress,
                    UInt(hostBuffer.count),
                    relayBuffer.baseAddress,
                    UInt(relayBuffer.count)
                )
            }
        }
        guard let result else {
            throw OHTTPError.native(lastErrorMessage(fallback: "OHTTP key configuration URL could not be derived"))
        }
        defer { zcashlc_string_free(result) }
        return String(cString: result)
    }

    /// The headers of the key configuration fetch of `gatewayHost`: the profile's, with the version 2 envelope's
    /// media type as `Accept` for a network that requires it.
    static func keyFetchHeaders(profile: OHTTPProfileInfo, gatewayHost: String) -> [(name: String, value: String)] {
        guard let accept = keyFetchAccept(gatewayHost: gatewayHost) else { return profile.keyFetchHeaders }
        return profile.keyFetchHeaders.map { header in
            header.name.caseInsensitiveCompare("Accept") == .orderedSame ? (name: header.name, value: accept) : header
        }
    }

    /// The `Accept` value of the key configuration fetch of `gatewayHost` when it is not the profile's (the
    /// version 2 envelope's media type), else nil.
    static func keyFetchAccept(gatewayHost: String) -> String? {
        let host = Array(gatewayHost.utf8)
        let result: UnsafeMutablePointer<CChar>? = host.withUnsafeBufferPointer {
            zcashlc_ohttp_key_fetch_accept($0.baseAddress, UInt($0.count))
        }
        guard let result else { return nil }
        defer { zcashlc_string_free(result) }
        return String(cString: result)
    }

    /// Installs the post-quantum settings of the networks of `configuration`: a network with version 2 keys requires
    /// the version 2 envelope, its anti-rollback state in ``OHTTPConfiguration/envelopeV2StateDirectory`` (version 2 is
    /// off when that is nil); each network's floor applies either way.
    ///
    /// - Throws: ``ZcashError/ohttpConfigurationInvalid(_:)`` with the core's message (the field and the rule
    ///   broken, never a value); nothing changes then.
    static func configureEnvelopeV2(_ configuration: OHTTPConfiguration?) throws {
        let path = configuration?.envelopeV2StateDirectory.map { Array($0.path.utf8) }
        let configured: Bool = withPostQuantumConfig(configuration?.mainnet) { mainnetConfig in
            withPostQuantumConfig(configuration?.testnet) { testnetConfig -> Bool in
                if let path {
                    return path.withUnsafeBufferPointer {
                        zcashlc_ohttp_configure_envelope_v2($0.baseAddress, UInt($0.count), mainnetConfig, testnetConfig)
                    }
                }
                return zcashlc_ohttp_configure_envelope_v2(nil, 0, mainnetConfig, testnetConfig)
            }
        }
        guard configured else {
            throw ZcashError.ohttpConfigurationInvalid(
                lastErrorMessage(fallback: "The OHTTP post-quantum configuration was refused")
            )
        }
    }

    /// Calls `body` with the post-quantum settings of `network` laid out as `zcashlc_ohttp_configure_envelope_v2` takes
    /// them, or with null for nil. The pointers are valid only during the call.
    private static func withPostQuantumConfig<R>(
        _ network: OHTTPNetworkConfiguration?,
        _ body: (UnsafePointer<FfiOhttpEnvelopeV2Config>?) -> R
    ) -> R {
        guard let network else { return body(nil) }
        let edKey = Array(network.signingPublicKeyV2Ed25519.utf8)
        let pqKey = Array(network.signingPublicKeyPQ.utf8)
        let edNext = Array(network.signingPublicKeyV2Ed25519Next.utf8)
        let pqNext = Array(network.signingPublicKeyPQNext.utf8)
        let floor = Array(network.pqFloor.utf8)
        let relay = Array(network.relayWeightsPublicKeyPQ.utf8)
        return edKey.withUnsafeBufferPointer { edBytes in
            pqKey.withUnsafeBufferPointer { pqBytes in
                edNext.withUnsafeBufferPointer { edNextBytes in
                    pqNext.withUnsafeBufferPointer { pqNextBytes in
                        floor.withUnsafeBufferPointer { floorBytes in
                            relay.withUnsafeBufferPointer { relayBytes in
                                let config = FfiOhttpEnvelopeV2Config(
                                    signing_pubkey_v2_ed25519: edBytes.baseAddress,
                                    signing_pubkey_v2_ed25519_len: UInt(edBytes.count),
                                    signing_pubkey_pq: pqBytes.baseAddress,
                                    signing_pubkey_pq_len: UInt(pqBytes.count),
                                    signing_pubkey_v2_ed25519_next: edNextBytes.baseAddress,
                                    signing_pubkey_v2_ed25519_next_len: UInt(edNextBytes.count),
                                    signing_pubkey_pq_next: pqNextBytes.baseAddress,
                                    signing_pubkey_pq_next_len: UInt(pqNextBytes.count),
                                    min_signing_generation: network.minSigningGeneration,
                                    pq_floor: floorBytes.baseAddress,
                                    pq_floor_len: UInt(floorBytes.count),
                                    relay_weights_pubkey_pq: relayBytes.baseAddress,
                                    relay_weights_pubkey_pq_len: UInt(relayBytes.count)
                                )
                                return withUnsafePointer(to: config) { body($0) }
                            }
                        }
                    }
                }
            }
        }
    }

    /// Whether `gatewayHost`'s network requires the version 2 envelope (its DNS source is then the version 2
    /// manifest and parts, never the version 1 record).
    static func dnsV2Required(gatewayHost: String) -> Bool {
        let host = Array(gatewayHost.utf8)
        return host.withUnsafeBufferPointer { zcashlc_ohttp_dns_v2_required($0.baseAddress, UInt($0.count)) }
    }

    /// The number of DNS-over-HTTPS resolvers, tried in index order.
    static func dohResolverCount() -> UInt32 {
        zcashlc_ohttp_doh_resolver_count()
    }

    /// The DoH query URL at resolver `resolver` of the version 2 manifest of `gatewayHost`'s network.
    static func dohV2ManifestURL(resolver: UInt32, gatewayHost: String) throws -> String {
        let host = Array(gatewayHost.utf8)
        let url: UnsafeMutablePointer<CChar>? = host.withUnsafeBufferPointer {
            zcashlc_ohttp_doh_v2_manifest_url(resolver, $0.baseAddress, UInt($0.count))
        }
        guard let url else {
            throw OHTTPError.keyConfigError(lastErrorMessage(fallback: "The version 2 DNS manifest URL could not be built"))
        }
        defer { zcashlc_string_free(url) }
        return String(cString: url)
    }

    /// The DoH query URLs at resolver `resolver` of the parts the version 2 manifest in `manifest` names, in order.
    static func dohV2PartURLs(resolver: UInt32, gatewayHost: String, manifest: Data) throws -> [String] {
        let host = Array(gatewayHost.utf8)
        let urls: UnsafeMutablePointer<CChar>? = host.withUnsafeBufferPointer { hostBuffer in
            manifest.withUnsafeBytes { body in
                zcashlc_ohttp_doh_v2_part_urls(
                    resolver,
                    hostBuffer.baseAddress,
                    UInt(hostBuffer.count),
                    body.bindMemory(to: UInt8.self).baseAddress,
                    UInt(body.count)
                )
            }
        }
        guard let urls else {
            throw OHTTPError.keyConfigError(lastErrorMessage(fallback: "The version 2 DNS manifest was refused"))
        }
        defer { zcashlc_string_free(urls) }
        return String(cString: urls).split(separator: "\n").map(String.init)
    }

    /// The version 2 envelope assembled from the DoH answers to the manifest and to its parts (in order), to verify
    /// with ``verifyKeyConfig(gatewayHost:envelope:now:)`` like one fetched through the relay.
    static func dohV2Assemble(gatewayHost: String, manifest: Data, parts: [Data]) throws -> Data {
        let host = Array(gatewayHost.utf8)
        let all = parts.reduce(into: Data()) { $0.append($1) }
        let lengths = parts.map { UInt($0.count) }
        var envelopeLen: UInt = 0
        let result: UnsafeMutablePointer<UInt8>? = host.withUnsafeBufferPointer { hostBuffer in
            manifest.withUnsafeBytes { manifestBytes in
                all.withUnsafeBytes { partBytes in
                    lengths.withUnsafeBufferPointer { lengthBuffer in
                        zcashlc_ohttp_doh_v2_assemble(
                            hostBuffer.baseAddress,
                            UInt(hostBuffer.count),
                            manifestBytes.bindMemory(to: UInt8.self).baseAddress,
                            UInt(manifestBytes.count),
                            partBytes.bindMemory(to: UInt8.self).baseAddress,
                            UInt(partBytes.count),
                            lengthBuffer.baseAddress,
                            UInt(lengthBuffer.count),
                            &envelopeLen
                        )
                    }
                }
            }
        }
        guard let result else {
            throw OHTTPError.keyConfigError(lastErrorMessage(fallback: "The version 2 DNS parts do not assemble"))
        }
        defer { zcashlc_ohttp_free_bytes(result, envelopeLen) }
        return Data(bytes: result, count: Int(envelopeLen))
    }

    /// The counters of the sender-context pool of the hybrid suite.
    static func senderPoolStats() -> OHTTPSenderPoolStats {
        let stats = zcashlc_ohttp_sender_pool_stats()
        return OHTTPSenderPoolStats(
            hits: stats.hits,
            misses: stats.misses,
            prepared: stats.prepared,
            expired: stats.expired,
            discarded: stats.discarded,
            prepareFailures: stats.prepare_failures,
            ready: stats.ready
        )
    }

    /// Lets the sender-context pool fill and fills it in the background; from then on it refills only when a request
    /// asks it for one. Returns at once.
    static func warmSenderPool() {
        zcashlc_ohttp_sender_pool_warm()
    }

    /// Drops every prepared sender context, the Slipstream engine's included, and stops refilling until the next warm.
    static func clearSenderPool() {
        zcashlc_ohttp_sender_pool_clear()
    }

    /// Hands the Slipstream engine the version 2 envelope verifier of every network that has one it does not have yet.
    ///
    /// - Throws: ``ZcashError/ohttpConfigurationInvalid(_:)`` with the core's message if the engine refused one.
    static func handOffEnvelopeV2ToEngine() throws {
        guard zcashlc_ohttp_envelope_v2_hand_off() else {
            throw ZcashError.ohttpConfigurationInvalid(
                lastErrorMessage(fallback: "The OHTTP version 2 settings were not handed to the sync engine")
            )
        }
    }

    /// What `network`'s anti-rollback state of the version 2 envelope is now. The state is shared with the Slipstream
    /// engine (one verifier per network). Reads the state file; never on the main thread.
    static func envelopeV2StateStatus(_ network: NetworkType) -> OHTTPEnvelopeV2StateStatus {
        OHTTPEnvelopeV2StateStatus(code: zcashlc_ohttp_envelope_v2_state_status(network == .testnet))
    }

    /// Removes `network`'s anti-rollback state of the version 2 envelope when it cannot be read; the network then
    /// fetches its key configuration afresh, in the SDK and in the engine.
    ///
    /// - Throws: ``ZcashError/rustOhttpEnvelopeV2StateReset(_:)`` with the core's message when nothing was removed:
    ///   the network does not read the version 2 envelope, its state reads, or its storage fails.
    static func resetEnvelopeV2State(_ network: NetworkType) throws {
        guard zcashlc_ohttp_envelope_v2_state_reset(network == .testnet) else {
            throw ZcashError.rustOhttpEnvelopeV2StateReset(
                lastErrorMessage(fallback: "The OHTTP version 2 anti-rollback state was not reset")
            )
        }
    }

#if DEBUG
    /// The Slipstream engine's sealing statistics as one JSON object (counts and durations only), for the measurement
    /// of a sync on a device; nil unless the native library was built with the `ohttp-trace` feature (QA builds).
    static func engineSealStatsJSON() -> String? {
        guard let json = zcashlc_slipstream_ohttp_seal_stats_json() else { return nil }
        defer { zcashlc_string_free(json) }
        return String(cString: json)
    }

    /// Starts the Slipstream engine's sealing statistics afresh, before the sync a measurement covers (a no-op without
    /// the `ohttp-trace` feature).
    static func resetEngineSealStats() {
        zcashlc_slipstream_ohttp_seal_stats_reset()
    }

    /// The sealing benchmark in nanoseconds: classic inline p50, p95, hybrid inline p50, p95, hybrid with a
    /// prepared context p50, p95, preparation p50, p95. Blocks; never on the main thread. Throws unless the native
    /// library was built with the `device-benchmarks` feature (benchmark builds only).
    static func sealBenchmark(iterations: UInt32) throws -> [UInt64] {
        var out = [UInt64](repeating: 0, count: 8)
        let succeeded = out.withUnsafeMutableBufferPointer { zcashlc_ohttp_seal_benchmark(iterations, $0.baseAddress) }
        guard succeeded else {
            throw OHTTPError.native(lastErrorMessage(fallback: "The OHTTP sealing benchmark failed"))
        }
        return out
    }

    /// The version 2 envelope benchmark in nanoseconds: first acceptance of the process, verify p50, p95, p99, max,
    /// cold acceptance p50, p95, p99, max, restart acceptance p50, p95, p99, max, then the envelope's bytes and the
    /// two iteration counts. A synthetic envelope signed with test keys, at a fixed time; scratch state files in
    /// `directory` (removed afterwards). Blocks; never on the main thread. Throws unless the native library was
    /// built with the `device-benchmarks` feature.
    static func envelopeV2Benchmark(directory: URL, verifyIterations: UInt32, acceptIterations: UInt32) throws -> [UInt64] {
        var out = [UInt64](repeating: 0, count: 16)
        let path = Array(directory.path.utf8)
        let succeeded = path.withUnsafeBufferPointer { dir in
            out.withUnsafeMutableBufferPointer {
                zcashlc_ohttp_envelope_v2_benchmark(dir.baseAddress, UInt(dir.count), verifyIterations, acceptIterations, $0.baseAddress)
            }
        }
        guard succeeded else {
            throw OHTTPError.native(lastErrorMessage(fallback: "The OHTTP envelope benchmark failed"))
        }
        return out
    }
#endif
}

// MARK: - Key sources, relay weights lookup and verification off the caller's executor

extension OHTTPNative {
    /// The queue the core's verification of a key-configuration envelope runs on, off the cooperative thread
    /// pool: a version 2 envelope costs an SLH-DSA verification and a durable write of the anti-rollback state
    /// under a file lock, which another process may hold for a while.
    private static let verificationQueue = DispatchQueue(label: "OHTTPNative.keyVerification", qos: .userInitiated)

    /// ``verifyKeyConfig(gatewayHost:envelope:now:)`` on ``verificationQueue``, for an async caller: its
    /// executor (an actor's, the cooperative pool) is not blocked while the core verifies and stores.
    static func verifyKeyConfigOffExecutor(gatewayHost: String, envelope: Data, now: Date) async throws -> OHTTPVerifiedKey {
        let key: OHTTPVerifiedKey = try await withCheckedThrowingContinuation { continuation in
            verificationQueue.async {
                continuation.resume(
                    with: Result { try verifyKeyConfig(gatewayHost: gatewayHost, envelope: envelope, now: now) }
                )
            }
        }
        // The verification itself is not interrupted; a caller cancelled meanwhile gets no key.
        try Task.checkCancellation()
        return key
    }

    /// The relays to fetch the signed key configuration of `gatewayHost` through, in the order to try them:
    /// the list order, or with version 2 relay weights on the core's own order (no excluded relay, the first
    /// drawn at random among the relays above weight 0, those of weight 0 last). Empty if the host is not the
    /// gateway of a configured network or no relay is left.
    static func keySources(for gatewayHost: String) -> [String] {
        let host = Array(gatewayHost.utf8)
        let result: UnsafeMutablePointer<CChar>? = host.withUnsafeBufferPointer { hostBuffer in
            zcashlc_ohttp_key_sources_for(profile, hostBuffer.baseAddress, UInt(hostBuffer.count))
        }
        guard let result else { return [] }
        defer { zcashlc_string_free(result) }
        return String(cString: result).split(separator: "\n").map(String.init)
    }

    /// The relays to ask for the version 2 relay weights object alone after a key fetch for `gatewayHost`
    /// succeeded: empty unless the fetched envelope gave no valid object and one is due (none held, or the
    /// newest one held in the last quarter of its validity). Never an excluded relay or one of weight 0.
    static func relayWeightsSources(for gatewayHost: String, now: Date) -> [String] {
        let host = Array(gatewayHost.utf8)
        let seconds = UInt64(max(0, now.timeIntervalSince1970))
        let result: UnsafeMutablePointer<CChar>? = host.withUnsafeBufferPointer { hostBuffer in
            zcashlc_ohttp_relay_weights_sources(hostBuffer.baseAddress, UInt(hostBuffer.count), seconds)
        }
        guard let result else { return [] }
        defer { zcashlc_string_free(result) }
        return String(cString: result).split(separator: "\n").map(String.init)
    }

    /// Verifies `envelope` (a key-configuration envelope of `gatewayHost` from another source) like
    /// ``verifyKeyConfig(gatewayHost:envelope:now:)`` and takes the relay weights object it carries; its key
    /// is not used. Whether it gave a valid object (false also for an envelope that is refused). Runs on
    /// ``verificationQueue``.
    static func takeRelayWeightsOffExecutor(gatewayHost: String, envelope: Data, now: Date) async -> Bool {
        await withCheckedContinuation { continuation in
            verificationQueue.async {
                let seconds = UInt64(max(0, now.timeIntervalSince1970))
                let host = Array(gatewayHost.utf8)
                let taken = host.withUnsafeBufferPointer { hostBuffer in
                    envelope.withUnsafeBytes { (json: UnsafeRawBufferPointer) -> Bool in
                        zcashlc_ohttp_take_relay_weights(
                            profile,
                            hostBuffer.baseAddress,
                            UInt(hostBuffer.count),
                            json.bindMemory(to: UInt8.self).baseAddress,
                            UInt(json.count),
                            seconds
                        )
                    }
                }
                continuation.resume(returning: taken)
            }
        }
    }
}
