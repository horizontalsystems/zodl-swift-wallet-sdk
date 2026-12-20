//! The ZIP 317 fees, as librustzcash computes them.
//!
//! [`zcashlc_zip317_marginal_fee_at`] and [`zcashlc_zip317_minimum_fee_at`] give the fee for a
//! network and a height. ZIP 2009 reduces the marginal fee from a height that depends on the
//! network.
//! [`zcashlc_zip317_marginal_fee`] takes neither and keeps the fee before the reduction.
//! [`zcashlc_zip317_pq_coin_spend_fee_at`] gives, for a network and a height, the fee to spend one
//! post-quantum transparent coin.

use std::fmt;

use ffi_helpers::panic::catch_panic;
use transparent::{
    builder::PqInputInfo,
    bundle::{
        OutPoint,
        pq::{self, bonsai},
    },
};
use zcash_primitives::transaction::{
    TxVersion,
    fees::{FeeRule, transparent::InputView, zip317},
};
use zcash_protocol::{
    consensus::{BlockHeight, Parameters},
    value::Zatoshis,
};
use zcash_script::script;

use crate::{parse_network, unwrap_exc_or};

// librustzcash deprecates the constant for `zip317::marginal_fee`, which takes the network and
// the height a transaction is expected to be mined at, and charges less from the ZIP 2009 fee
// reduction on. This function takes neither, so it keeps returning the constant, the value it
// has always returned.
#[allow(deprecated)]
use zcash_primitives::transaction::fees::zip317::MARGINAL_FEE;

#[cfg(test)]
mod tests;

/// What [`zcashlc_zip317_marginal_fee_at`], [`zcashlc_zip317_minimum_fee_at`] and
/// [`zcashlc_zip317_pq_coin_spend_fee_at`] return, with the last error set, when they cannot give
/// a fee. No fee is negative, so a caller cannot mistake it for one.
const FEE_UNAVAILABLE: i64 = -1;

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
/// before the fee reduction of ZIP 2009 and 1,000 from it. The reduction takes effect at 3,590,000
/// on mainnet and 4,465,026 on testnet. A custom network takes the height of its base network:
/// mainnet's or testnet's, or its own NU7 activation height when its base is regtest (never, when
/// NU7 does not activate there).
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
    unwrap_exc_or(res, FEE_UNAVAILABLE)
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
    unwrap_exc_or(res, FEE_UNAVAILABLE)
}

/// Why the fee to spend a post-quantum coin could not be computed.
#[derive(Debug)]
#[non_exhaustive]
enum PqCoinSpendFeeError {
    /// The placeholder post-quantum input could not be built.
    Input(transparent::builder::PqInputError),
    /// The ZIP 317 fee rule rejected the transaction shape.
    Fee(zip317::FeeError),
}

impl fmt::Display for PqCoinSpendFeeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PqCoinSpendFeeError::Input(e) => write!(f, "cannot build the PQ input: {e}"),
            PqCoinSpendFeeError::Fee(e) => write!(f, "cannot compute the ZIP 317 fee: {e}"),
        }
    }
}

impl std::error::Error for PqCoinSpendFeeError {}

/// The ZIP 317 fee to spend one single-key (Bonsai) post-quantum coin in full to one transparent
/// address, for a transaction expected to be mined at `target_height`.
fn pq_coin_spend_fee<P: Parameters>(
    params: &P,
    target_height: BlockHeight,
) -> Result<Zatoshis, PqCoinSpendFeeError> {
    // Every placeholder below leaves the size unchanged. The key bytes are not validated, and the
    // size depends only on the shape of the body, which is fixed for a single Bonsai key. The
    // coin's value is not part of the serialized input. The outpoint only has to be non-null.
    let key = bonsai::PublicKey::from_array([1; bonsai::PUBLIC_KEY_BYTES]);
    let body = script::Code(key.single_key_body().to_vec());
    let coin = pq::Output::new(
        Zatoshis::ZERO,
        pq::Scheme::BONSAI,
        pq::Commitment::from_body(&body.0),
    );
    let input = PqInputInfo::from_parts(OutPoint::new([1; 32], 0), coin, body)
        .map_err(PqCoinSpendFeeError::Input)?;
    zip317::FeeRule::standard()
        .fee_required(
            params,
            target_height,
            [InputView::serialized_size(
                &input,
                TxVersion::suggested_for_height(params, target_height),
            )],
            [zip317::P2PKH_STANDARD_OUTPUT_SIZE],
            0,
            0,
            0,
            0,
        )
        .map_err(PqCoinSpendFeeError::Fee)
}

/// Returns the fee, in zatoshis, of a transaction that is expected to be mined at `target_height`
/// on the network `network_id` names and that spends one coin of a post-quantum transparent
/// address with a single-key (Bonsai) body, in full, to one transparent address. Before NU8 it is
/// 53 logical actions: 265,000 zatoshis before the fee reduction of ZIP 2009 and 53,000 from it,
/// which follows the height like [`zcashlc_zip317_marginal_fee_at`]. From NU8, ZIP 317 Revision 3
/// counts the bytes of a post-quantum input at a fifth of their size, so the spend is 10 logical
/// actions: 10,000 zatoshis today, on mainnet (NU8 at 3,685,000) and testnet (NU8 at 4,726,000)
/// alike.
///
/// A spend into Orchard or Ironwood, or one with shielded change, costs more, because each
/// shielded bundle is padded to at least two actions.
///
/// The input size and the fee are librustzcash's. The function is not gated on NU8. Stateless: it
/// reads no database.
///
/// Returns `-1`, with the last error set, for an unknown or unregistered network.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_zip317_pq_coin_spend_fee_at(network_id: u32, target_height: u32) -> i64 {
    let res = catch_panic(|| {
        let network = parse_network(network_id)?;
        let fee = pq_coin_spend_fee(&network, BlockHeight::from_u32(target_height))?;
        // The fee is far below `i64::MAX`.
        Ok(i64::try_from(fee.into_u64())?)
    });
    unwrap_exc_or(res, FEE_UNAVAILABLE)
}
