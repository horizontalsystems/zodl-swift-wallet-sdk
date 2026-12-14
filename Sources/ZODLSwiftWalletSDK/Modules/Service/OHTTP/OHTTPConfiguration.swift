//
//  OHTTPConfiguration.swift
//  ZODLSwiftWalletSDK
//
//  The OHTTP configuration the app installs at launch with `OHTTPEndpoints.configure(_:)`: for mainnet and
//  testnet, the gateway host, the relay URL, the DNS name of the gateway's signed key configuration, the key
//  that signs it and, optionally, the key that signs the gateway's relay weights block. The SDK carries none of
//  these values, so OHTTP is off until the app installs them.
//

import Foundation
import os

/// The OHTTP configuration of one network, as the app has it.
///
/// ``OHTTPEndpoints/configure(_:)`` checks every value against the rule its property states. The values are
/// never shown: the description, and what reflection shows (`dump`, test failure messages), says only whether
/// each one is set.
public struct OHTTPNetworkConfiguration: Equatable, Sendable, CustomStringConvertible {
    /// The gateway's host name, which is also the `:authority` of the lightwalletd requests sent through it:
    /// a lower-case bare DNS host name (no scheme, port, path or trailing dot).
    public let gatewayHost: String
    /// The URL sealed requests are posted to: `https://`, a host (a DNS name or an IP literal), an optional numeric
    /// port and an optional path, without userinfo, query, fragment, backslash, whitespace or control characters.
    ///
    /// Or several relays in front of the same gateway, separated by `,` (each entry after the first starting
    /// `https://`, at most 8, no relay twice), such as `https://relay-a.example/relay,https://relay-b.example/relay`.
    /// Each request goes to one of them, chosen for it, every relay with an equal share. The first relay is the
    /// stable one: ``OHTTPEndpoints/relayURL(for:)`` returns it, and the signed key configuration is fetched through
    /// it first. Keep the order when the list changes otherwise.
    public let relayURL: String
    /// The DNS TXT name of the gateway's signed key configuration, its last-resort source: a lower-case bare DNS
    /// host name.
    public let keysDNSName: String
    /// The key the gateway's key configuration is signed with: a raw Ed25519 public key as 64 hex digits (either
    /// case), a valid curve point not of small order.
    public let signingPublicKey: String
    /// The key the gateway's relay weights block (the shares of the relays, carried in the signed key
    /// configuration) is signed with, in the form of ``signingPublicKey`` and different from it and from the
    /// other network's keys. Empty (the default): no key, no block is read and every relay keeps an equal share,
    /// exactly as without it. With a key, a valid block sets the relays' shares while it is valid
    /// (``OHTTPEndpoints/relayWeightsBlockID(for:)`` names the block in force).
    public let relayWeightsPublicKey: String
    // The post-quantum values are optional and experimental; empty (the defaults) means exactly the behaviour
    // without them. The version 2 envelope is used only when ``OHTTPConfiguration/envelopeV2StateDirectory`` is set
    // and ``signingPublicKeyV2Ed25519`` is.

    /// The Ed25519 half of the key pair the gateway's version 2 key-configuration envelope is signed with,
    /// `ed25519:<generation>:<64 hex>`.
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public let signingPublicKeyV2Ed25519: String
    /// Its SLH-DSA-SHA2-256s half, `slh-dsa-sha2-256s:<generation>:<128 hex>`, of the same generation; set exactly
    /// when ``signingPublicKeyV2Ed25519`` is.
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public let signingPublicKeyPQ: String
    /// The successor pair's Ed25519 half (another generation), or empty.
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public let signingPublicKeyV2Ed25519Next: String
    /// The successor pair's SLH-DSA-SHA2-256s half, or empty.
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public let signingPublicKeyPQNext: String
    /// The lowest signing generation of the version 2 envelope this release accepts (default 0).
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public let minSigningGeneration: UInt64
    /// The release's post-quantum floor: `none` (the default, also empty) or `pq1` (only the hybrid suite: a key
    /// configuration without it leaves the SDK's own OHTTP transport unavailable for the network, never classic).
    /// `pq1` is refused by ``OHTTPEndpoints/configure(_:)`` unless the network has the version 2 envelope on (its
    /// key pair and ``OHTTPConfiguration/envelopeV2StateDirectory``). The floor and the version 2 envelope cover
    /// the SDK's own transport (the light client calls through the gateway and their key fetches); the routes the
    /// released sync engine makes on its own still read the version 1 envelope and may seal classic, until the
    /// engine release with the post-quantum client.
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public let pqFloor: String
    /// The ML-DSA-87 key of the gateway's version 2 relay weights object, `ml-dsa-87:<generation>:<5184 hex>`, or
    /// empty. With it, on a network with the version 2 envelope on and a ``relayWeightsPublicKey``, the object a
    /// version 2 envelope carries sets the relays' shares and may exclude relays (its state in
    /// `ohttp-relay-weights-v2-<network>.bin` in ``OHTTPConfiguration/envelopeV2StateDirectory``). Empty, malformed or
    /// without those, the relays work as without it (logged, never an error).
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public let relayWeightsPublicKeyPQ: String

    public init(
        gatewayHost: String,
        relayURL: String,
        keysDNSName: String,
        signingPublicKey: String,
        relayWeightsPublicKey: String = "",
        signingPublicKeyV2Ed25519: String = "",
        signingPublicKeyPQ: String = "",
        signingPublicKeyV2Ed25519Next: String = "",
        signingPublicKeyPQNext: String = "",
        minSigningGeneration: UInt64 = 0,
        pqFloor: String = "",
        relayWeightsPublicKeyPQ: String = ""
    ) {
        self.gatewayHost = gatewayHost
        self.relayURL = relayURL
        self.keysDNSName = keysDNSName
        self.signingPublicKey = signingPublicKey
        self.relayWeightsPublicKey = relayWeightsPublicKey
        self.signingPublicKeyV2Ed25519 = signingPublicKeyV2Ed25519
        self.signingPublicKeyPQ = signingPublicKeyPQ
        self.signingPublicKeyV2Ed25519Next = signingPublicKeyV2Ed25519Next
        self.signingPublicKeyPQNext = signingPublicKeyPQNext
        self.minSigningGeneration = minSigningGeneration
        self.pqFloor = pqFloor
        self.relayWeightsPublicKeyPQ = relayWeightsPublicKeyPQ
    }

    public var description: String {
        let fields = shownValues.map { "\($0.key): \($0.value)" }
        return "OHTTPNetworkConfiguration(\(fields.joined(separator: ", ")))"
    }

    /// Each value's name, with `<set>` or `<empty>` in place of the value. The relay weights key is named only when
    /// set, so that a configuration without one is shown as before.
    private var shownValues: [(key: String, value: Any)] {
        var values: [(key: String, value: Any)] = [
            ("gatewayHost", Self.shown(gatewayHost)),
            ("relayURL", Self.shown(relayURL)),
            ("keysDNSName", Self.shown(keysDNSName)),
            ("signingPublicKey", Self.shown(signingPublicKey))
        ]
        if !relayWeightsPublicKey.isEmpty {
            values.append(("relayWeightsPublicKey", Self.shown(relayWeightsPublicKey)))
        }
        let postQuantum: [(key: String, value: String)] = [
            ("signingPublicKeyV2Ed25519", signingPublicKeyV2Ed25519),
            ("signingPublicKeyPQ", signingPublicKeyPQ),
            ("signingPublicKeyV2Ed25519Next", signingPublicKeyV2Ed25519Next),
            ("signingPublicKeyPQNext", signingPublicKeyPQNext),
            ("pqFloor", pqFloor),
            ("relayWeightsPublicKeyPQ", relayWeightsPublicKeyPQ)
        ]
        for (key, value) in postQuantum where !value.isEmpty {
            values.append((key, Self.shown(value)))
        }
        if minSigningGeneration != 0 {
            values.append(("minSigningGeneration", "<set>"))
        }
        return values
    }

    private static func shown(_ value: String) -> String {
        value.isEmpty ? "<empty>" : "<set>"
    }
}

extension OHTTPNetworkConfiguration: CustomReflectable {
    /// Reflection shows what ``description`` shows: whether each value is set, never the value.
    public var customMirror: Mirror {
        Mirror(self, children: shownValues.map { (label: $0.key as String?, value: $0.value) }, displayStyle: .struct)
    }
}

/// The OHTTP configuration of mainnet and testnet that the app installs at launch with
/// ``OHTTPEndpoints/configure(_:)``. A network left nil has OHTTP off. The two networks must not share a value
/// (host names and URLs compared ignoring ASCII case).
///
/// The description says which networks and values are set, never a value.
public struct OHTTPConfiguration: Equatable, Sendable, CustomStringConvertible {
    /// The configuration of mainnet, or nil for OHTTP off on mainnet.
    public let mainnet: OHTTPNetworkConfiguration?
    /// The configuration of testnet, or nil for OHTTP off on testnet.
    public let testnet: OHTTPNetworkConfiguration?
    /// A directory in the app's container (Application Support, kept across launches and updates, not shared
    /// with other apps) for the anti-rollback state of the version 2 key-configuration envelope. The SDK creates
    /// it if needed, with complete-until-first-authentication file protection and excluded from backups. Set, the
    /// networks that carry ``OHTTPNetworkConfiguration/signingPublicKeyV2Ed25519`` fetch and accept only the version 2
    /// envelope, and seal under the higher of their ``OHTTPNetworkConfiguration/pqFloor`` and the floor the envelope
    /// signs (`pq1`: only the post-quantum hybrid suite); the version 2 relay weights state is kept here too.
    /// Nil (the default): version 2 is off and every network uses the version 1 envelope, as before; a network that
    /// carries version 2 keys is then refused by ``OHTTPEndpoints/configure(_:)``. Experimental.
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public let envelopeV2StateDirectory: URL?

    public init(
        mainnet: OHTTPNetworkConfiguration?,
        testnet: OHTTPNetworkConfiguration?,
        envelopeV2StateDirectory: URL? = nil
    ) {
        self.mainnet = mainnet
        self.testnet = testnet
        self.envelopeV2StateDirectory = envelopeV2StateDirectory
    }

    public var description: String {
        let stateDirectory = envelopeV2StateDirectory == nil ? "" : ", envelopeV2StateDirectory: <set>"
        return "OHTTPConfiguration(mainnet: \(mainnet?.description ?? "nil"), testnet: \(testnet?.description ?? "nil")\(stateDirectory))"
    }
}

/// What a check of a network's anti-rollback state of the version 2 key-configuration envelope found
/// (``OHTTPEndpoints/envelopeV2StateStatus(for:)``). The SDK and the Slipstream engine share the state (one per
/// network), so the answer holds for both. While the state fails, no key configuration of the network is used: the
/// SDK's OHTTP requests and the engine's sync fail for that network, never falling back to the version 1 envelope.
///
/// - Experimental: post-quantum OHTTP; may change without a major release.
public enum OHTTPEnvelopeV2StateStatus: Equatable, Sendable {
    /// The network does not read the version 2 envelope.
    case off
    /// The state reads (or nothing is stored yet, and the release's floors apply alone).
    case readable
    /// The stored state cannot be read: damaged, truncated, or of a format this release does not know.
    case unreadable
    /// The state file holds the other network's state: a misplaced file, not a damaged one. Not reset by
    /// ``OHTTPEndpoints/resetEnvelopeV2State(for:)``.
    case otherNetwork
    /// The state's storage fails: the file cannot be opened or read (data protection before the first unlock after a
    /// restart, a full disk). Removing the file would not repair it; the storage has to work again.
    case storageFailing
    /// The check itself failed.
    case unknown

    /// Whether the state fails: no key configuration of the network is used until it is repaired.
    public var isFailing: Bool {
        switch self {
        case .unreadable, .otherNetwork, .storageFailing: return true
        case .off, .readable, .unknown: return false
        }
    }

    /// Whether ``OHTTPEndpoints/resetEnvelopeV2State(for:)`` repairs it.
    public var isRepairedByReset: Bool {
        self == .unreadable
    }

    init(code: Int32) {
        switch code {
        case 0: self = .off
        case 1: self = .readable
        case 2: self = .unreadable
        case 3: self = .otherNetwork
        case 4: self = .storageFailing
        default: self = .unknown
        }
    }
}

/// The counters of the pool of prepared sender contexts of the post-quantum hybrid suite since the process started:
/// sealings that used one (``hits``) or sealed inline (``misses``), contexts ``prepared``, dropped unused for their age
/// (``expired``) or a key change (``discarded``), failed preparations, and how many are ``ready`` now. Counts only:
/// nothing about a request.
///
/// - Experimental: post-quantum OHTTP; may change without a major release.
public struct OHTTPSenderPoolStats: Equatable, Sendable {
    public let hits: UInt64
    public let misses: UInt64
    public let prepared: UInt64
    public let expired: UInt64
    public let discarded: UInt64
    public let prepareFailures: UInt64
    public let ready: UInt64
}

extension OHTTPEndpoints {
    /// What ``configure(_:)`` installed last, and how many configurations it has installed.
    private struct Installed: Sendable {
        var configuration: OHTTPConfiguration?
        var generation: UInt64 = 0
    }

    private static let installed = OSAllocatedUnfairLock(initialState: Installed())

    /// Installs the OHTTP configuration of mainnet and testnet for the whole process, replacing the one installed
    /// before.
    ///
    /// Call it once at launch, before anything else in the SDK: OHTTP is off until it is called. Every OHTTP route
    /// reads this configuration: the lightwalletd gateways, the hosts the gateways carry (``proxyURL(for:)``),
    /// the Slipstream engine and voting sessions. A Slipstream sync pass and a voting session keep the
    /// configuration they started with; a new one applies from the next start or session.
    ///
    /// `nil`, like a network the configuration leaves nil, turns OHTTP off: that network's gateway host is then a
    /// plain server, ``gatewayHost(for:)`` returns nil for the network and ``isGateway(_:)`` is false for the host.
    /// With no network configured, ``proxyURL(for:)`` returns nil for every URL. A voting session on a network with
    /// OHTTP off reaches the predefined vote and PIR servers on a plain direct connection when Tor is off, where
    /// with OHTTP on it rides the gateway and fails closed; with Tor on it uses Tor either way.
    ///
    /// - Throws: ``ZcashError/ohttpConfigurationInvalid(_:)`` when a value breaks the rule its
    ///   ``OHTTPNetworkConfiguration`` property states, or when mainnet and testnet share a value. The message
    ///   names the network, the field and the rule, never the value, and the configuration installed before stays.
    public static func configure(_ configuration: OHTTPConfiguration?) throws {
        try installed.withLock { state in
            // The native layer checks the values and installs them first; the copy here changes only once they
            // are accepted, under the same lock, so both layers always hold the same configuration. The version 2
            // envelope goes first, so that a key it refuses leaves the configuration installed before in place.
            try prepareEnvelopeV2StateDirectory(configuration?.envelopeV2StateDirectory)
            try OHTTPNative.configureEnvelopeV2(configuration)
            do {
                try OHTTPNative.configure(mainnet: configuration?.mainnet, testnet: configuration?.testnet)
            } catch {
                // The networks were refused: the version 2 settings go back to those of the configuration installed
                // before (accepted then), so that both layers hold one configuration again. The engine had none of
                // the refused settings: it gets them only below, once the whole configuration is accepted.
                // Only restored settings are marked accepted: were the restore refused, the settings in force are the
                // refused ones, which must not reach the engine.
                if (try? OHTTPNative.configureEnvelopeV2(state.configuration)) != nil {
                    try? OHTTPNative.handOffEnvelopeV2ToEngine()
                }
                throw error
            }
            // The Slipstream engine gets the version 2 verifiers now. From then on a configuration that removes a
            // network's version 2 keys, or other post-quantum settings for it, is refused until the app restarts (the engine keeps
            // the verifier it got).
            // The settings were checked as the engine checks them, so it does not refuse them; were it to, the
            // configuration still stands here and the next engine use (a sync start, a voting session) retries the
            // hand-off and fails closed.
            try? OHTTPNative.handOffEnvelopeV2ToEngine()
            state.configuration = configuration
            state.generation += 1
        }
    }

    /// Creates the version 2 envelope's state directory if needed, protected until the first unlock after a restart
    /// and excluded from backups (the state is per device; a restored copy could hold an older state).
    private static func prepareEnvelopeV2StateDirectory(_ directory: URL?) throws {
        guard var directory else { return }
        do {
            try FileManager.default.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication]
            )
            // A directory that existed already gets the same protection (best effort: not every platform has it).
            try? FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication],
                ofItemAtPath: directory.path
            )
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try directory.setResourceValues(values)
        } catch {
            throw ZcashError.ohttpConfigurationInvalid("The OHTTP version 2 envelope state directory could not be created")
        }
    }

    /// The counters of the pool of prepared sender contexts of the post-quantum hybrid suite, for diagnostics and
    /// measurements. Counts only.
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public static func senderPoolStats() -> OHTTPSenderPoolStats {
        OHTTPNative.senderPoolStats()
    }

    /// Lets the pool of sender contexts of the hybrid suite fill, and fills it in the background: call it when the app
    /// comes to the foreground (a sync start calls it too). From then on the pool refills only when a request asks
    /// it for one. Returns at once; prepares nothing without a hybrid gateway key.
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public static func warmSenderPool() {
        OHTTPNative.warmSenderPool()
    }

    /// Drops every prepared sender context and stops refilling until the next ``warmSenderPool()``: call it when the app
    /// goes to the background. The Slipstream engine's own pool is emptied too, its fill threads stopped until its next
    /// key load or request.
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public static func clearSenderPool() {
        OHTTPNative.clearSenderPool()
    }

    /// What `network`'s anti-rollback state of the version 2 envelope is now: the SDK and the Slipstream engine share the
    /// state file, so a state that cannot be read shows here whichever of them met it. A write failure shows only when
    /// the SDK's own request met it (recently, with no envelope accepted since); one only the engine met does not. A sync that fails with
    /// ``ZcashError/rustSlipstreamOhttpEnvelopeStateFailed(_:)`` carries this status too. Reads the state file; call
    /// it off the main thread.
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public static func envelopeV2StateStatus(for network: NetworkType) -> OHTTPEnvelopeV2StateStatus {
        OHTTPNative.envelopeV2StateStatus(network)
    }

    /// Repairs `network`'s anti-rollback state of the version 2 envelope when it cannot be read
    /// (``OHTTPEnvelopeV2StateStatus/isRepairedByReset``): removes the state file, then the SDK and the engine fetch
    /// the network's key configuration afresh (a sync session that is running keeps its failure until it restarts).
    /// Until the next envelope is accepted, the release's floors and keys apply alone, without the protection the
    /// stored state gave against an older envelope. The SDK never does this by itself: it is the app's decision.
    ///
    /// - Throws: ``ZcashError/rustOhttpEnvelopeV2StateReset(_:)`` when nothing was removed: the network does not read
    ///   the version 2 envelope, its state reads, or its storage fails.
    /// - Experimental: post-quantum OHTTP; may change without a major release.
    public static func resetEnvelopeV2State(for network: NetworkType) throws {
        // Under the lock of `configure(_:)`, so that a reset never meets settings that are still being configured.
        try installed.withLock { _ in
            try OHTTPNative.resetEnvelopeV2State(network)
        }
    }

    /// The configuration ``configure(_:)`` installed last, or nil while there is none and OHTTP is off.
    public static var configuration: OHTTPConfiguration? {
        installed.withLock { $0.configuration }
    }

    /// Whether the installed configuration turns OHTTP on for mainnet, testnet or both.
    static var isConfigured: Bool {
        installed.withLock { $0.configuration?.mainnet != nil || $0.configuration?.testnet != nil }
    }

    /// Changes with every configuration ``configure(_:)`` installs, so that what was cached under one configuration
    /// (the gateways' verified keys in ``OHTTPKeyCache``) is never used under another.
    static var configurationGeneration: UInt64 {
        installed.withLock { $0.generation }
    }
}
