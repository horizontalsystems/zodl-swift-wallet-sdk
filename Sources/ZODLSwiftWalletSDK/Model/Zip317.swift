//
//  Zip317.swift
//  ZODLSwiftWalletSDK
//

import Foundation

/// The fees of the [ZIP 317](https://zips.z.cash/zip-0317) fee rule, as librustzcash computes
/// them.
///
/// [ZIP 2009](https://zips.z.cash/zip-2009) reduces the marginal fee from 5,000 to 1,000 zatoshis
/// from a height that depends on the network: 3,590,000 on mainnet and 4,465,026 on testnet. A
/// `.regtest` network takes the height of its base: mainnet's or testnet's for a network from
/// `ZcashNetworkBuilder.custom(base:activationHeights:)` based on either, and otherwise its NU7
/// activation height (never, when NU7 does not activate there). A fee therefore depends on the
/// network and on the height at which the transaction is expected to be mined.
public enum Zip317 {
    /// The ZIP 317 marginal fee: the fee per logical action of a transaction that is expected to
    /// be mined at `targetHeight` on `networkType`. For a transaction built now, `targetHeight`
    /// is the block after the chain tip. Note selection leaves out notes worth this fee or less.
    ///
    /// The value is read from librustzcash, so a wallet need not hardcode it. Stateless: safe to
    /// call before any ``Synchronizer`` exists.
    ///
    /// - Throws: `ZcashError.rustZip317Fee` when `targetHeight` is negative or above `UInt32.max`,
    ///   or when the Rust layer does not know the network.
    public static func marginalFee(networkType: NetworkType, targetHeight: BlockHeight) throws -> Zatoshi {
        try ZcashRustBackend.zip317MarginalFee(networkType: networkType, targetHeight: targetHeight)
    }

    /// The ZIP 317 minimum fee: the smallest fee of a transaction that is expected to be mined at
    /// `targetHeight` on `networkType`. It is the marginal fee times the grace actions of the
    /// rule.
    ///
    /// - Throws: `ZcashError.rustZip317Fee` when `targetHeight` is negative or above `UInt32.max`,
    ///   or when the Rust layer does not know the network.
    public static func minimumFee(networkType: NetworkType, targetHeight: BlockHeight) throws -> Zatoshi {
        try ZcashRustBackend.zip317MinimumFee(networkType: networkType, targetHeight: targetHeight)
    }

    /// The ZIP 317 fee of a transaction expected to be mined at `targetHeight` on `networkType`
    /// that spends one coin of a post-quantum transparent address in full to one transparent
    /// address. This is the cheapest way to spend such a coin: a spend into Orchard or Ironwood,
    /// or one with shielded change, costs more.
    ///
    /// The value is read from librustzcash, never hardcoded. Stateless: safe to call before any
    /// ``Synchronizer`` exists. It does not need librustzcash's post-quantum wallet support and does not throw
    /// `ZcashError.quantumSafeNotSupported`.
    ///
    /// - Throws: `ZcashError.rustZip317Fee` when `targetHeight` is negative or above `UInt32.max`,
    ///   or when the Rust layer does not know the network.
    @_spi(QuantumSafe)
    public static func quantumSafeCoinSpendFee(networkType: NetworkType, targetHeight: BlockHeight) throws -> Zatoshi {
        try ZcashRustBackend.zip317QuantumSafeCoinSpendFee(networkType: networkType, targetHeight: targetHeight)
    }

    /// The ZIP 317 marginal fee before the ZIP 2009 fee reduction: 5,000 zatoshis.
    ///
    /// From the ZIP 2009 height the fee rule charges 1,000 zatoshis per logical action, so this
    /// value is higher than the fee that transactions pay now.
    @available(
        *,
        deprecated,
        message: "The marginal fee depends on the network and on the height since ZIP 2009. Use marginalFee(networkType:targetHeight:)."
    )
    public static let marginalFee: Zatoshi = ZcashRustBackend.zip317MarginalFee()
}
