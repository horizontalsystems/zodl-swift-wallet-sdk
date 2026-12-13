//! Proposals that spend only from the pools the caller chooses.
//!
//! A transfer is proposed by [`propose_transfer`] under a [`SpendPolicy`], which names the pools
//! its inputs may come from. The FFI's ordinary transfers (`zcashlc_propose_transfer` and
//! `zcashlc_propose_transfer_from_uri`) pass [`SpendPolicy::default`]: every shielded pool and no
//! transparent funds. `zcashlc_propose_transfer_from_pools` passes the shielded pools the caller
//! chose, as a bit set [`shielded_pools`] decodes, and `zcashlc_propose_transparent_transfer`
//! passes [`transparent_spend_policy`]: transparent funds only. A send-max over chosen pools is
//! the user's send-max, [`send_max::propose`](crate::send_max::propose), over those pools.
//!
//! There is no transparent send-max: upstream's send-max selects shielded notes only.
//!
//! The decoders here turn the FFI's arguments into domain values, with the classified errors the
//! wallet reports for a malformed argument. None of their messages carries the argument.

use std::fmt;

use tracing::debug;
use zcash_address::ZcashAddress;
use zcash_client_backend::{
    data_api::{
        InputSource, MaxSpendMode, WalletRead, WalletWrite,
        wallet::{
            ConfirmationsPolicy,
            input_selection::{SpendPolicy, TransparentSpendPolicy},
        },
    },
    fees::{SplitPolicy, StandardFeeRule},
    proposal::Proposal,
    zip321::{Payment, TransactionRequest},
};
use zcash_protocol::{ShieldedPool, consensus::Parameters, memo::MemoBytes, value::Zatoshis};

use crate::error_report::{ClassifiedError, ErrorKind};
use crate::ffi;
use crate::size_bound::{self, TransactionSizeBound};

#[cfg(test)]
mod tests;

/// The bit that selects the Sapling pool in the FFI's pool bit set.
pub(crate) const SAPLING: u32 = 1 << 0;

/// The bit that selects the Orchard pool in the FFI's pool bit set.
pub(crate) const ORCHARD: u32 = 1 << 1;

/// The bit that selects the Ironwood pool in the FFI's pool bit set.
pub(crate) const IRONWOOD: u32 = 1 << 2;

/// Every bit the FFI's pool bit set may carry.
const KNOWN_POOLS: u32 = SAPLING | ORCHARD | IRONWOOD;

/// Every pool set the FFI's bit set can name, indexed by its bits, in [`ShieldedPool`] order.
///
/// A table rather than a set built per call so that a choice is `'static`, as
/// [`send_max::SendMaxRequest`](crate::send_max::SendMaxRequest) holds its pools. Index 0, the
/// empty set, is never returned: [`shielded_pools`] refuses it.
const POOL_SETS: [&[ShieldedPool]; 8] = [
    &[],
    &[ShieldedPool::Sapling],
    &[ShieldedPool::Orchard],
    &[ShieldedPool::Sapling, ShieldedPool::Orchard],
    &[ShieldedPool::Ironwood],
    &[ShieldedPool::Sapling, ShieldedPool::Ironwood],
    &[ShieldedPool::Orchard, ShieldedPool::Ironwood],
    &[
        ShieldedPool::Sapling,
        ShieldedPool::Orchard,
        ShieldedPool::Ironwood,
    ],
];

/// A transfer proposal over a wallet whose received notes are identified by `NoteRef`.
pub(crate) type TransferProposal<NoteRef> = Proposal<StandardFeeRule, NoteRef>;

/// Decodes the FFI's pool bit set ([`SAPLING`], [`ORCHARD`], [`IRONWOOD`]) into the shielded
/// pools it chooses.
///
/// Refuses a set that chooses no pool, which could only ever propose nothing, and a set with a
/// bit this build does not know, rather than ignoring the bit and spending from fewer pools than
/// the caller asked for.
pub(crate) fn shielded_pools(
    bits: u32,
    context: &'static str,
) -> Result<&'static [ShieldedPool], ClassifiedError> {
    let unknown_pool =
        || ClassifiedError::new(context, ErrorKind::NoteSelectionFailed, "unknown pool");
    if bits == 0 {
        return Err(ClassifiedError::new(
            context,
            ErrorKind::NoteSelectionFailed,
            "no shielded pool selected",
        ));
    }
    if bits & !KNOWN_POOLS != 0 {
        return Err(unknown_pool());
    }
    usize::try_from(bits)
        .ok()
        .and_then(|index| POOL_SETS.get(index))
        .copied()
        .ok_or_else(unknown_pool)
}

/// The policy that spends notes from `pools` and no transparent funds.
pub(crate) fn shielded_spend_policy(pools: &[ShieldedPool]) -> SpendPolicy {
    SpendPolicy::shielded_pools(pools.iter().copied())
}

/// The policy that spends transparent funds only: non-coinbase outputs received by any of the
/// account's transparent receivers, as many as the payment needs. Spending outputs of more than
/// one receiver links those receivers on-chain.
pub(crate) fn transparent_spend_policy() -> SpendPolicy {
    SpendPolicy::shielded_pools([]).with_transparent(TransparentSpendPolicy::any_account_addr())
}

/// Decodes a recipient address.
pub(crate) fn recipient(to: &str, context: &'static str) -> Result<ZcashAddress, ClassifiedError> {
    to.parse().map_err(|e| {
        debug!("{context}: recipient address did not parse: {e}");
        ClassifiedError::new(
            context,
            ErrorKind::InvalidRecipient,
            "the recipient address could not be parsed",
        )
    })
}

/// Decodes a memo: none for a null pointer, otherwise the 512 bytes it points to.
///
/// # Safety
///
/// `memo` must either be null or point to a 512-byte array that is valid for reads and is not
/// mutated for the duration of the call.
pub(crate) unsafe fn memo(
    memo: *const u8,
    context: &'static str,
) -> Result<Option<MemoBytes>, ClassifiedError> {
    if memo.is_null() {
        return Ok(None);
    }
    MemoBytes::from_bytes(unsafe { std::slice::from_raw_parts(memo, 512) })
        .map(Some)
        .map_err(|e| {
            debug!("{context}: memo rejected: {e}");
            ClassifiedError::new(context, ErrorKind::InvalidMemo, "the memo was rejected")
        })
}

/// Decodes how much of an account a send-max spends.
pub(crate) fn max_spend_mode(mode: ffi::MaxSpendMode) -> MaxSpendMode {
    match mode {
        ffi::MaxSpendMode::MaxSpendable => MaxSpendMode::MaxSpendable,
        ffi::MaxSpendMode::Everything => MaxSpendMode::Everything,
    }
}

/// Decodes the single payment a transfer FFI function takes: `value` zatoshis to `to`, with the
/// memo `memo` points to, if any.
///
/// # Safety
///
/// `memo` must satisfy the requirements of [`memo`].
pub(crate) unsafe fn payment_request(
    to: &str,
    value: i64,
    memo: *const u8,
    context: &'static str,
) -> Result<TransactionRequest, ClassifiedError> {
    let value = Zatoshis::from_nonnegative_i64(value).map_err(|_| {
        ClassifiedError::new(
            context,
            ErrorKind::InvalidAmount,
            "the requested amount is negative or out of range",
        )
    })?;
    let to = recipient(to, context)?;
    let memo = unsafe { self::memo(memo, context) }?;

    let payment = Payment::new(to, Some(value), memo, None, None, vec![]).map_err(|e| {
        debug!("{context}: payment could not be constructed: {e}");
        ClassifiedError::new(
            context,
            ErrorKind::InvalidPaymentRequest,
            "the payment could not be constructed",
        )
    })?;
    TransactionRequest::new(vec![payment]).map_err(|e| {
        debug!("{context}: transaction request could not be constructed: {e:?}");
        ClassifiedError::new(
            context,
            ErrorKind::InvalidPaymentRequest,
            "the transaction request could not be constructed",
        )
    })
}

/// What to pay, from which funds, and under which limits.
#[derive(Debug, Clone)]
pub(crate) struct TransferRequest {
    /// The payments the transfer makes.
    pub(crate) payments: TransactionRequest,
    /// The pools, and the transparent funds, its inputs may come from.
    pub(crate) spend_policy: SpendPolicy,
    /// How its change is split into notes, which depends on the account (see
    /// [`crate::change_split_policy`]).
    pub(crate) split_policy: SplitPolicy,
    /// The confirmations a note or output needs before it is spendable.
    pub(crate) confirmations_policy: ConfirmationsPolicy,
    /// The caps the proposal is held to below consensus. A proposal that exceeds them fails as
    /// [`ErrorKind::TransactionTooLarge`].
    pub(crate) size_bound: TransactionSizeBound,
}

/// Proposes the transfer `request` describes from `account`.
///
/// Always ZIP 317 fees, with change returned to Orchard. Locked outputs, which belong to another
/// in-flight proposal, are never selected, and the selected inputs are not locked: the proposal
/// is built to be signed and broadcast, not held open for a later commitment.
///
/// `context` names the FFI entry point, as [`ClassifiedError::new`] describes. A failure is
/// returned classified by [`ClassifiedError::classify_greedy_proposing`], as a send-max failure
/// is, and its unredacted description is logged at `debug!`, where it stays on the device.
pub(crate) fn propose_transfer<DbT, P>(
    db: &mut DbT,
    params: &P,
    account: <DbT as InputSource>::AccountId,
    request: TransferRequest,
    context: &'static str,
) -> Result<TransferProposal<<DbT as InputSource>::NoteRef>, ClassifiedError>
where
    DbT: WalletWrite + InputSource<Error = <DbT as WalletRead>::Error>,
    <DbT as InputSource>::NoteRef: Copy + Eq + Ord + fmt::Display,
    <DbT as WalletRead>::Error: fmt::Display,
    P: Parameters + Clone,
{
    let (change_strategy, input_selector) = crate::zip317_helper(None, request.split_policy);
    let lock_inputs = None;
    let proposed_version = None;

    let proposal = zcash_client_backend::data_api::wallet::propose_transfer::<
        _,
        _,
        _,
        _,
        std::convert::Infallible,
    >(
        db,
        params,
        account,
        &input_selector,
        &change_strategy,
        request.payments,
        request.confirmations_policy,
        &request.spend_policy,
        lock_inputs,
        proposed_version,
    )
    .map_err(|e| {
        debug!("{context} failed: {e}");
        ClassifiedError::classify_greedy_proposing(context, &e)
    })?;
    size_bound::enforce(&proposal, params, &request.size_bound, context)?;

    Ok(proposal)
}
