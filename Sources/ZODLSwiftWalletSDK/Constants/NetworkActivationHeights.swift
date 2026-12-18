//
//  NetworkActivationHeights.swift
//  ZODLSwiftWalletSDK
//
//  Network-upgrade activation heights for a custom (regtest) network.
//

import Foundation

/// The activation heights of each Zcash network upgrade for a **custom / regtest** network, mirroring
/// the Rust core's `LocalNetwork`. Network upgrades activate in order, so a `nil` height means the
/// upgrade has no height of its own: it activates together with the next upgrade that has a height,
/// and does not activate on this network when no later upgrade has one.
///
/// Use this with ``ZcashNetworkBuilder/regtest(activationHeights:)`` to point the SDK at a
/// custom-parameter `lightwalletd` (for example an Ironwood testing backend) whose network upgrades
/// activate at arbitrary heights instead of the hardcoded mainnet/testnet values. See `MIGRATING.md`.
///
/// Set the heights to match the full node / `lightwalletd` you are connecting to (mirroring that
/// node's `nuparams`). The Rust core refuses heights that go backwards, where an upgrade's height is
/// below the height of an earlier upgrade, and registers nothing: ``Initializer`` and
/// `OrchardMigration` then fail with ``ZcashError/customNetworkActivationOrder``. Heights with gaps
/// are fine: with only `sapling` and `nu5` set, Overwinter activates with Sapling, Blossom through
/// NU5 activate with NU5, and no later upgrade activates.
public struct NetworkActivationHeights: Equatable, Hashable, Sendable {
    public var overwinter: BlockHeight?
    public var sapling: BlockHeight?
    public var blossom: BlockHeight?
    public var heartwood: BlockHeight?
    public var canopy: BlockHeight?
    public var nu5: BlockHeight?
    public var nu6: BlockHeight?
    public var nu6_1: BlockHeight?
    public var nu6_2: BlockHeight?
    /// NU6.3 — the "Ironwood" (Orchard note-version V3) activation height.
    public var nu6_3: BlockHeight?
    /// NU7 activation height.
    public var nu7: BlockHeight?
    /// NU8 activation height.
    public var nu8: BlockHeight?

    /// The height Sapling activates at, following the activation order of the Rust core: `sapling`
    /// when set, else the height of the first upgrade after Sapling that has one, else `nil`.
    var saplingActivation: BlockHeight? {
        sapling ?? [blossom, heartwood, canopy, nu5, nu6, nu6_1, nu6_2, nu6_3, nu7, nu8].compactMap { $0 }.first
    }

    public init(
        overwinter: BlockHeight? = nil,
        sapling: BlockHeight? = nil,
        blossom: BlockHeight? = nil,
        heartwood: BlockHeight? = nil,
        canopy: BlockHeight? = nil,
        nu5: BlockHeight? = nil,
        nu6: BlockHeight? = nil,
        nu6_1: BlockHeight? = nil,
        nu6_2: BlockHeight? = nil,
        nu6_3: BlockHeight? = nil,
        nu7: BlockHeight? = nil,
        nu8: BlockHeight? = nil
    ) {
        self.overwinter = overwinter
        self.sapling = sapling
        self.blossom = blossom
        self.heartwood = heartwood
        self.canopy = canopy
        self.nu5 = nu5
        self.nu6 = nu6
        self.nu6_1 = nu6_1
        self.nu6_2 = nu6_2
        self.nu6_3 = nu6_3
        self.nu7 = nu7
        self.nu8 = nu8
    }

    /// Every network upgrade through NU6.3 active from height 1, and NU7 and NU8 not activated — the default set
    /// used when a regtest network is built without explicit heights
    /// (``ZcashNetworkBuilder/network(for:)`` with ``NetworkType/regtest``). Coinholder voting's built-in
    /// regtest schedule activates NU6.3 at height 10 and NU7 at height 11, so this default agrees only
    /// at snapshot 10; voting refuses snapshots 1–9 and 11+ unless custom heights select the same branch.
    public static let allActiveFromGenesis = NetworkActivationHeights(
        overwinter: 1,
        sapling: 1,
        blossom: 1,
        heartwood: 1,
        canopy: 1,
        nu5: 1,
        nu6: 1,
        nu6_1: 1,
        nu6_2: 1,
        nu6_3: 1
    )
}
