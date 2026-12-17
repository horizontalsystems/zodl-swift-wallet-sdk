//! Pricing and proposing the move of an account's funds to its post-quantum receiver.
//!
//! The move is one version 7 transaction that pays the account's post-quantum receiver at external
//! index 0 from the sources the caller chooses: every note of a shielded pool that is spendable
//! now, an exact value from a shielded pool, or every legacy transparent output. The fee is
//! deducted from the payment, and change returns as one internal Ironwood note. librustzcash does
//! the selection and the pricing, see [`quote_move_to_pq_receiver`]; this module converts the
//! caller's sources, runs both calls with ZIP 317 fees and the relay limit of ZIP 273
//! ([`MaxTransactionSize::ZIP_273_DEFAULT`]), and classifies their refusals.

use std::fmt;

use tracing::debug;
use zcash_client_backend::{
    data_api::{
        InputSource, MaxSpendMode, WalletRead,
        wallet::{
            ConfirmationsPolicy,
            pq_transfer::{
                PqTransferAmount, PqTransferSources, propose_move_to_pq_receiver,
                quote_move_to_pq_receiver,
            },
        },
    },
    fees::StandardFeeRule,
    proposal::{MaxTransactionSize, Proposal},
};
use zcash_protocol::{consensus::Parameters, value::Zatoshis};

use crate::{
    error_report::ClassifiedError,
    ffi::{
        QUANTUM_SAFE_SOURCE_EXACT, QUANTUM_SAFE_SOURCE_MAX, QUANTUM_SAFE_SOURCE_NONE,
        QuantumSafeMoveSources,
    },
};

#[cfg(test)]
mod tests;

/// The `context` the failures of [`quote_move`] are classified under.
const QUOTE_CONTEXT: &str = "quote_quantum_safe_move";

/// The `context` the failures of [`propose_move`] are classified under.
const PROPOSE_CONTEXT: &str = "propose_quantum_safe_move";

/// A shielded pool the move can take funds from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MoveSourcePool {
    Sapling,
    Orchard,
    Ironwood,
}

impl fmt::Display for MoveSourcePool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MoveSourcePool::Sapling => write!(f, "Sapling"),
            MoveSourcePool::Orchard => write!(f, "Orchard"),
            MoveSourcePool::Ironwood => write!(f, "Ironwood"),
        }
    }
}

/// Why the caller's sources are not valid sources of the move.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum MoveSourcesError {
    /// The kind of this pool's source is none of the kinds the interface defines.
    UnknownKind(MoveSourcePool),
    /// The exact value of this pool's source is more than the maximum amount of money.
    ValueOutOfRange(MoveSourcePool),
}

impl fmt::Display for MoveSourcesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MoveSourcesError::UnknownKind(pool) => {
                write!(f, "The {pool} source of the move has an unknown kind.")
            }
            MoveSourcesError::ValueOutOfRange(pool) => write!(
                f,
                "The exact value of the {pool} source of the move is out of range."
            ),
        }
    }
}

impl std::error::Error for MoveSourcesError {}

/// Converts one shielded pool's kind and value, as the caller gave them.
fn pool_source(
    pool: MoveSourcePool,
    kind: u32,
    value: u64,
) -> Result<Option<PqTransferAmount>, MoveSourcesError> {
    match kind {
        QUANTUM_SAFE_SOURCE_NONE => Ok(None),
        QUANTUM_SAFE_SOURCE_EXACT => Zatoshis::from_u64(value)
            .map(|value| Some(PqTransferAmount::Exact(value)))
            .map_err(|_| MoveSourcesError::ValueOutOfRange(pool)),
        QUANTUM_SAFE_SOURCE_MAX => Ok(Some(PqTransferAmount::All(MaxSpendMode::MaxSpendable))),
        _ => Err(MoveSourcesError::UnknownKind(pool)),
    }
}

/// Converts the sources the caller gave to the ones librustzcash takes.
///
/// The legacy transparent source is all or nothing: it takes [`MaxSpendMode::Everything`], which
/// fails rather than leave legacy funds behind.
pub(crate) fn move_sources(
    sources: &QuantumSafeMoveSources,
) -> Result<PqTransferSources, MoveSourcesError> {
    let legacy_transparent = sources
        .transparent
        .then_some(PqTransferAmount::All(MaxSpendMode::Everything));
    Ok(PqTransferSources::new(
        legacy_transparent,
        pool_source(
            MoveSourcePool::Sapling,
            sources.sapling_kind,
            sources.sapling_value,
        )?,
        pool_source(
            MoveSourcePool::Orchard,
            sources.orchard_kind,
            sources.orchard_value,
        )?,
        pool_source(
            MoveSourcePool::Ironwood,
            sources.ironwood_kind,
            sources.ironwood_value,
        )?,
    ))
}

/// Prices the move of `sources` of `account`: the fee in zatoshis. Nothing is written.
///
/// A failure is returned classified by [`ClassifiedError::classify_quantum_safe_move`], and its
/// unredacted description is logged at `debug!`, where it stays on the device.
pub(crate) fn quote_move<DbT, P>(
    db: &DbT,
    params: &P,
    account: <DbT as InputSource>::AccountId,
    sources: PqTransferSources,
    confirmations_policy: ConfirmationsPolicy,
) -> Result<Zatoshis, ClassifiedError>
where
    DbT: WalletRead
        + InputSource<Error = <DbT as WalletRead>::Error, AccountId = <DbT as WalletRead>::AccountId>,
    <DbT as WalletRead>::Error: fmt::Display,
    <DbT as InputSource>::NoteRef: fmt::Display,
    P: Parameters,
{
    quote_move_to_pq_receiver(
        db,
        params,
        account,
        sources,
        confirmations_policy,
        MaxTransactionSize::ZIP_273_DEFAULT,
    )
    .map_err(|e| {
        debug!("{QUOTE_CONTEXT} failed: {e}");
        ClassifiedError::classify_quantum_safe_move(QUOTE_CONTEXT, &e)
    })
}

/// Proposes the move of `sources` of `account`, with ZIP 317 fees. Nothing is written.
///
/// Failures are classified as [`quote_move`]'s are.
pub(crate) fn propose_move<DbT, P>(
    db: &DbT,
    params: &P,
    account: <DbT as InputSource>::AccountId,
    sources: PqTransferSources,
    confirmations_policy: ConfirmationsPolicy,
) -> Result<Proposal<StandardFeeRule, <DbT as InputSource>::NoteRef>, ClassifiedError>
where
    DbT: WalletRead
        + InputSource<Error = <DbT as WalletRead>::Error, AccountId = <DbT as WalletRead>::AccountId>,
    <DbT as WalletRead>::Error: fmt::Display,
    <DbT as InputSource>::NoteRef: fmt::Display,
    P: Parameters,
{
    propose_move_to_pq_receiver(
        db,
        params,
        account,
        sources,
        confirmations_policy,
        MaxTransactionSize::ZIP_273_DEFAULT,
    )
    .map_err(|e| {
        debug!("{PROPOSE_CONTEXT} failed: {e}");
        ClassifiedError::classify_quantum_safe_move(PROPOSE_CONTEXT, &e)
    })
}
