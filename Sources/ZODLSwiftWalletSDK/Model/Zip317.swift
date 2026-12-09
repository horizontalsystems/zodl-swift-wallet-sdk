//
//  Zip317.swift
//  ZODLSwiftWalletSDK
//

import Foundation

/// Constants of the [ZIP 317](https://zips.z.cash/zip-0317) fee rule, as librustzcash defines
/// them.
public enum Zip317 {
    /// The ZIP 317 marginal fee per logical action beyond the grace actions, before the ZIP 2009
    /// fee reduction: 5,000 zatoshis.
    ///
    /// From the ZIP 2009 height (mainnet 3,590,000, testnet 4,465,026) the fee rule charges 1,000
    /// zatoshis per logical action, and note selection leaves out only notes worth 1,000 or less.
    /// From that height this value overstates both. The value is read from librustzcash, so a
    /// wallet need not hardcode it. Stateless: safe to read before any ``Synchronizer`` exists.
    public static let marginalFee: Zatoshi = ZcashRustBackend.zip317MarginalFee()
}
