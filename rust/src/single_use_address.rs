//! Reserving a single-use (ephemeral) transparent address, and classifying why that can fail.

use std::fmt;

use tracing::debug;
use transparent::address::TransparentAddress;
use zcash_client_backend::data_api::{TransactionExpiry, WalletWrite};
use zcash_client_backend::wallet::{Exposure, GapMetadata};
use zcash_client_sqlite::{AccountUuid, WalletDb, error::SqliteClientError, util::Clock};
use zcash_protocol::consensus;

use crate::error_report::{ClassifiedError, ErrorKind};

/// The `context` single-use address failures are classified under.
const CONTEXT: &str = "get_single_use_taddr";

/// Why [`reserve_single_use_address`] could not reserve an address.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum SingleUseAddressError {
    /// The account reached its gap limit of single-use addresses: earlier ones must be paid and
    /// confirmed before another can be reserved.
    GapLimitReached,
    /// The wallet reserved no address.
    NoAddressReserved,
    /// The reserved address lies beyond the gap. Upstream picks the addresses it reserves from
    /// inside the issue window, so a fresh reservation cannot; handing it out would give the app
    /// an address a restore could miss.
    BeyondGap,
    /// The reserved address is reported as already recoverable.
    AlreadyRecoverable,
    /// The reserved address is reported with an unknown derivation.
    DerivationUnknown,
    /// The reserved address is reported as not exposed.
    NotExposed,
    /// The wallet reports that it cannot know whether the reserved address is exposed.
    ExposureCannotBeKnown,
    /// The wallet failed to reserve an address.
    Wallet(SqliteClientError),
}

impl SingleUseAddressError {
    /// The error `zcashlc_get_single_use_taddr` reports: the gap limit as a [`ClassifiedError`]
    /// of kind [`ErrorKind::GapLimitReached`], which the wallet can act on, and every other
    /// failure unclassified, with its message.
    pub(crate) fn into_ffi_error(self) -> anyhow::Error {
        match self {
            SingleUseAddressError::GapLimitReached => anyhow::Error::from(ClassifiedError::new(
                CONTEXT,
                ErrorKind::GapLimitReached,
                "the account reached its gap limit of single-use addresses; earlier ones must be paid and confirmed first",
            )),
            other => anyhow::Error::from(other),
        }
    }
}

impl fmt::Display for SingleUseAddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SingleUseAddressError::GapLimitReached => write!(
                f,
                "The account reached its gap limit of one-time-use addresses"
            ),
            SingleUseAddressError::NoAddressReserved => {
                write!(f, "Unable to reserve a new one-time-use address")
            }
            SingleUseAddressError::BeyondGap => write!(
                f,
                "A fresh reservation reported a one-time-use address beyond the gap"
            ),
            SingleUseAddressError::AlreadyRecoverable => write!(
                f,
                "A fresh reservation reported a one-time-use address that is already recoverable"
            ),
            SingleUseAddressError::DerivationUnknown => write!(
                f,
                "A fresh reservation reported a one-time-use address with unknown derivation"
            ),
            SingleUseAddressError::NotExposed => write!(
                f,
                "A fresh reservation reported a one-time-use address as not exposed"
            ),
            SingleUseAddressError::ExposureCannotBeKnown => write!(
                f,
                "A fresh reservation reported that exposure of a one-time-use address cannot be known"
            ),
            SingleUseAddressError::Wallet(e) => {
                write!(f, "Error while generating one-time-use address: {e}")
            }
        }
    }
}

impl std::error::Error for SingleUseAddressError {}

/// Reserves the next single-use address of `account`, returning it with its position in the gap
/// and the gap limit.
///
/// The deposit comes from outside the wallet, so no expiry is known and the reservation is never
/// released. A wallet that has reached its gap limit fails with
/// [`SingleUseAddressError::GapLimitReached`].
pub(crate) fn reserve_single_use_address<P, CL, R>(
    db: &mut WalletDb<rusqlite::Connection, P, CL, R>,
    account: AccountUuid,
) -> Result<(TransparentAddress, u32, u32), SingleUseAddressError>
where
    P: consensus::Parameters,
    CL: Clock,
    R: rand::Rng,
{
    let addrs = match db.reserve_next_n_ephemeral_addresses(account, 1, TransactionExpiry::NEVER) {
        Ok(addrs) => addrs,
        Err(SqliteClientError::ReachedGapLimit(scope, index)) => {
            debug!("{CONTEXT}: reached the gap limit in scope {scope:?} at index {index}");
            return Err(SingleUseAddressError::GapLimitReached);
        }
        Err(e) => return Err(SingleUseAddressError::Wallet(e)),
    };
    let Some((addr, meta)) = addrs.first() else {
        return Err(SingleUseAddressError::NoAddressReserved);
    };
    match meta.exposure() {
        Exposure::Exposed {
            gap_metadata:
                GapMetadata::InGap {
                    gap_position,
                    gap_limit,
                },
            ..
        } => Ok((*addr, gap_position, gap_limit)),
        Exposure::Exposed {
            gap_metadata: GapMetadata::BeyondGap { .. },
            ..
        } => Err(SingleUseAddressError::BeyondGap),
        Exposure::Exposed {
            gap_metadata: GapMetadata::GapRecoverable { .. },
            ..
        } => Err(SingleUseAddressError::AlreadyRecoverable),
        Exposure::Exposed {
            gap_metadata: GapMetadata::DerivationUnknown,
            ..
        } => Err(SingleUseAddressError::DerivationUnknown),
        Exposure::Unknown => Err(SingleUseAddressError::NotExposed),
        Exposure::CannotKnow => Err(SingleUseAddressError::ExposureCannotBeKnown),
    }
}

#[cfg(test)]
mod tests;
