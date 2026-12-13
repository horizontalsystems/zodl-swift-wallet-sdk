//
//  SDKSynchronizer+NU8Bridge.swift
//
//  HS NU8 bridge: the NU8 activation height of Mainnet/Testnet set at runtime, for a host that
//  learns it before a build carries it (ZIP 280 leaves the Mainnet height TBD). Process-global per
//  network type: it applies to every Initializer and Synchronizer of that network in the process,
//  including ones already running. Policy (where the height comes from, whether to trust it) lives
//  in the app.

import Foundation

extension SDKSynchronizer {
    /// Sets the NU8 activation height of `networkType` (`.mainnet` or `.testnet`). Returns `false`,
    /// leaving the height unchanged, for `.regtest`, a height that does not fit a block height, or
    /// one at or below NU7's activation height.
    @discardableResult
    public static func setNU8ActivationHeight(_ height: BlockHeight, for networkType: NetworkType) -> Bool {
        guard height > 0 else { return false }
        return ZcashRustBackend.setNU8ActivationHeight(height, networkType: networkType)
    }

    /// Drops a height set with ``setNU8ActivationHeight(_:for:)``; the compiled-in one applies again.
    @discardableResult
    public static func clearNU8ActivationHeight(for networkType: NetworkType) -> Bool {
        ZcashRustBackend.clearNU8ActivationHeight(networkType: networkType)
    }

    /// The NU8 activation height in effect for `networkType`: the runtime one, else the compiled-in
    /// one; `nil` when there is none.
    public static func nu8ActivationHeight(for networkType: NetworkType) -> BlockHeight? {
        ZcashRustBackend.nu8ActivationHeight(networkType: networkType)
    }

    /// The NU8 activation height compiled into this build, ignoring a runtime one; `nil` when the
    /// build has none for `networkType`.
    public static func defaultNU8ActivationHeight(for networkType: NetworkType) -> BlockHeight? {
        ZcashRustBackend.defaultNU8ActivationHeight(networkType: networkType)
    }
}
