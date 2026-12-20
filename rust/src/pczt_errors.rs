//! Typed errors for the FFI entry points that take or create a PCZT.

use std::fmt;

use pczt::ValidationError;
use tracing::debug;
use zcash_client_backend::data_api::error::{Error as WalletError, PcztError};
use zcash_client_backend::proposal::ProposalError;

use crate::error_report::ClassifiedError;

#[cfg(test)]
mod tests;

/// The `context` a classified PCZT creation failure is reported under.
const CREATE_PCZT_CONTEXT: &str = "create_pczt_from_proposal";

/// A PCZT that librustzcash refused when a role took it, because it is not internally
/// consistent (two inputs that spend the same coin, for example).
#[derive(Debug)]
pub(crate) struct InvalidPcztError(ValidationError);

impl From<ValidationError> for InvalidPcztError {
    fn from(error: ValidationError) -> Self {
        InvalidPcztError(error)
    }
}

impl fmt::Display for InvalidPcztError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the PCZT is invalid: {:?}", self.0)
    }
}

impl std::error::Error for InvalidPcztError {}

/// Why `zcashlc_create_pczt_from_proposal` could not create a PCZT from a proposal.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum PcztCreationError<E> {
    /// The proposal pays a post-quantum receiver, which a PCZT cannot carry yet. It is
    /// classified, because a wallet can act on it: pay without a PCZT, or not at all.
    PqReceiverNotSupported(ClassifiedError),
    /// The PCZT would exceed a ZIP 218 shielded action limit, which upstream checks again when it
    /// builds the PCZT, though the proposal was checked. It is classified, because a wallet can
    /// act on it: split the payment.
    ShieldedActionLimitExceeded(ClassifiedError),
    /// Any other failure of `create_pczt_from_proposal`.
    Wallet(E),
}

impl<E> PcztCreationError<E>
where
    E: fmt::Debug + fmt::Display + Send + Sync + 'static,
{
    /// The error `zcashlc_create_pczt_from_proposal` reports: the post-quantum refusal as its
    /// [`ClassifiedError`], and every other failure unclassified, with its message.
    pub(crate) fn into_ffi_error(self) -> anyhow::Error {
        match self {
            PcztCreationError::PqReceiverNotSupported(classified)
            | PcztCreationError::ShieldedActionLimitExceeded(classified) => {
                anyhow::Error::from(classified)
            }
            other => anyhow::Error::from(other),
        }
    }
}

impl<E: fmt::Display> fmt::Display for PcztCreationError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PcztCreationError::PqReceiverNotSupported(classified)
            | PcztCreationError::ShieldedActionLimitExceeded(classified) => {
                write!(f, "{classified}")
            }
            PcztCreationError::Wallet(e) => {
                write!(f, "Error creating PCZT from single-step proposal: {e}")
            }
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for PcztCreationError<E> {}

/// Refuses a PCZT that carries a post-quantum transparent output, with the error librustzcash
/// gave before it could build one.
///
/// A PCZT is signed on a hardware wallet, and nothing is stored or returned on this path.
pub(crate) fn refuse_post_quantum_outputs<DbE, CtE, SelE, FeeE, ChE, NoteRef>(
    pczt: pczt::Pczt,
) -> Result<pczt::Pczt, WalletError<DbE, CtE, SelE, FeeE, ChE, NoteRef>> {
    // UPSTREAM(firmware): Keystone and Ledger cannot sign post-quantum transparent payments yet
    if pczt.transparent().pq_outputs().is_empty() {
        Ok(pczt)
    } else {
        Err(WalletError::Pczt(PcztError::PqReceiverNotSupported))
    }
}

/// The [`PcztCreationError`] for `e`, which `create_pczt_from_proposal` returned.
///
/// Only the refusal of a payment to a post-quantum receiver and the refusal of a transaction over
/// a ZIP 218 limit are classified. Every other failure keeps its message.
pub(crate) fn pczt_creation_error<DbE, CtE, SelE, FeeE, ChE, NoteRef>(
    e: WalletError<DbE, CtE, SelE, FeeE, ChE, NoteRef>,
) -> PcztCreationError<WalletError<DbE, CtE, SelE, FeeE, ChE, NoteRef>>
where
    WalletError<DbE, CtE, SelE, FeeE, ChE, NoteRef>: fmt::Display,
{
    // UPSTREAM(firmware): Keystone and Ledger cannot sign post-quantum transparent payments yet
    if matches!(e, WalletError::Pczt(PcztError::PqReceiverNotSupported)) {
        debug!("{CREATE_PCZT_CONTEXT} failed: {e}");
        return PcztCreationError::PqReceiverNotSupported(ClassifiedError::classify(
            CREATE_PCZT_CONTEXT,
            &e,
        ));
    }
    if matches!(
        e,
        WalletError::Proposal(ProposalError::ShieldedActionLimitExceeded(_))
    ) {
        debug!("{CREATE_PCZT_CONTEXT} failed: {e}");
        return PcztCreationError::ShieldedActionLimitExceeded(ClassifiedError::classify(
            CREATE_PCZT_CONTEXT,
            &e,
        ));
    }
    PcztCreationError::Wallet(e)
}
