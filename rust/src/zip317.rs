//! The ZIP 317 fee rule's constants, as librustzcash defines them.

// librustzcash deprecates the constant for `zip317::marginal_fee`, which takes the network and
// the height a transaction is expected to be mined at, and charges less from the ZIP 2009 fee
// reduction on. This function takes neither, so it keeps returning the constant, the value it
// has always returned.
#[allow(deprecated)]
use zcash_primitives::transaction::fees::zip317::MARGINAL_FEE;

#[cfg(test)]
mod tests;

/// Returns the ZIP 317 marginal fee before the ZIP 2009 fee reduction: 5,000 zatoshis. It is the
/// fee charged per logical action beyond the grace actions, and the value below which a note costs
/// more to spend than it carries.
///
/// From the ZIP 2009 height (mainnet 3,590,000, testnet 4,465,026) librustzcash charges 1,000
/// zatoshis per logical action, and note selection leaves out only notes worth 1,000 or less. From
/// that height this value overstates both.
///
/// The value is librustzcash's `zcash_primitives::transaction::fees::zip317::MARGINAL_FEE`, so a
/// caller never has to restate it. Stateless: it reads no database and cannot fail.
#[unsafe(no_mangle)]
#[allow(deprecated)]
pub extern "C" fn zcashlc_zip317_marginal_fee() -> u64 {
    u64::from(MARGINAL_FEE)
}
