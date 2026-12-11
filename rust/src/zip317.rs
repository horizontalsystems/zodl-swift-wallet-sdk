//! The ZIP 317 fees, as librustzcash computes them.
//!
//! [`zcashlc_zip317_marginal_fee_at`] and [`zcashlc_zip317_minimum_fee_at`] give the fee for a
//! network and a height. ZIP 2009 reduces the marginal fee from a fixed height on each network.
//! [`zcashlc_zip317_marginal_fee`] takes neither and keeps the fee before the reduction.

use ffi_helpers::panic::catch_panic;
use zcash_primitives::transaction::fees::zip317;
use zcash_protocol::consensus::BlockHeight;

use crate::{parse_network, unwrap_exc_or};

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

/// Returns the ZIP 317 marginal fee, in zatoshis, for a transaction that is expected to be mined
/// at `target_height` on the network `network_id` names: the fee per logical action. It is 5,000
/// before the fee reduction of ZIP 2009 and 1,000 from it (mainnet 3,590,000, testnet 4,465,026,
/// the NU7 activation height on a custom network).
///
/// The value is librustzcash's `zcash_primitives::transaction::fees::zip317::marginal_fee`.
/// Stateless: it reads no database.
///
/// Returns `-1`, with the last error set, for an unknown or unregistered network.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_zip317_marginal_fee_at(network_id: u32, target_height: u32) -> i64 {
    let res = catch_panic(|| {
        let network = parse_network(network_id)?;
        let fee = zip317::marginal_fee(&network, BlockHeight::from_u32(target_height));
        // The marginal fee is far below `i64::MAX`.
        Ok(i64::try_from(fee.into_u64())?)
    });
    unwrap_exc_or(res, -1)
}

/// Returns the ZIP 317 minimum fee, in zatoshis, for a transaction that is expected to be mined
/// at `target_height` on the network `network_id` names: the marginal fee times the grace
/// actions. It is 10,000 before the fee reduction of ZIP 2009 and 2,000 from it.
///
/// The value is librustzcash's `zcash_primitives::transaction::fees::zip317::minimum_fee`.
/// Stateless: it reads no database.
///
/// Returns `-1`, with the last error set, for an unknown or unregistered network.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_zip317_minimum_fee_at(network_id: u32, target_height: u32) -> i64 {
    let res = catch_panic(|| {
        let network = parse_network(network_id)?;
        let fee = zip317::minimum_fee(&network, BlockHeight::from_u32(target_height));
        // The minimum fee is far below `i64::MAX`.
        Ok(i64::try_from(fee.into_u64())?)
    });
    unwrap_exc_or(res, -1)
}
