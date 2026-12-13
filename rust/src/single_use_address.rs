//! Reserving a single-use (ephemeral) transparent address, and classifying why that can fail.

use anyhow::anyhow;
use tracing::debug;
use transparent::address::TransparentAddress;
use zcash_client_backend::data_api::{TransactionExpiry, WalletWrite};
use zcash_client_backend::wallet::{Exposure, GapMetadata};
use zcash_client_sqlite::{AccountUuid, WalletDb, error::SqliteClientError, util::Clock};
use zcash_protocol::consensus;

use crate::error_report::{ClassifiedError, ErrorKind};

/// The `context` single-use address failures are classified under.
const CONTEXT: &str = "get_single_use_taddr";

/// Reserves the next single-use address of `account`, returning it with its position in the gap
/// and the gap limit.
///
/// The deposit comes from outside the wallet, so no expiry is known and the reservation is never
/// released. A wallet that has reached its gap limit fails with [`ErrorKind::GapLimitReached`].
pub(crate) fn reserve_single_use_address<P, CL, R>(
    db: &mut WalletDb<rusqlite::Connection, P, CL, R>,
    account: AccountUuid,
) -> anyhow::Result<(TransparentAddress, u32, u32)>
where
    P: consensus::Parameters,
    CL: Clock,
    R: rand::Rng,
{
    match db.reserve_next_n_ephemeral_addresses(account, 1, TransactionExpiry::NEVER) {
        Ok(addrs) => {
            let Some((addr, meta)) = addrs.first() else {
                return Err(anyhow!("Unable to reserve a new one-time-use address"));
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
                // Upstream picks the addresses it reserves from inside the issue window, so a
                // fresh reservation cannot lie beyond the gap. Reporting it as an address the
                // app may use would hand out one a restore could miss.
                Exposure::Exposed {
                    gap_metadata: GapMetadata::BeyondGap { .. },
                    ..
                } => Err(anyhow!(
                    "A fresh reservation reported a one-time-use address beyond the gap"
                )),
                Exposure::Exposed {
                    gap_metadata: GapMetadata::GapRecoverable { .. },
                    ..
                } => Err(anyhow!(
                    "A fresh reservation reported a one-time-use address that is already recoverable"
                )),
                Exposure::Exposed {
                    gap_metadata: GapMetadata::DerivationUnknown,
                    ..
                } => Err(anyhow!(
                    "A fresh reservation reported a one-time-use address with unknown derivation"
                )),
                Exposure::Unknown => Err(anyhow!(
                    "A fresh reservation reported a one-time-use address as not exposed"
                )),
                Exposure::CannotKnow => Err(anyhow!(
                    "A fresh reservation reported that exposure of a one-time-use address cannot be known"
                )),
            }
        }
        Err(SqliteClientError::ReachedGapLimit(scope, index)) => {
            debug!("{CONTEXT}: reached the gap limit in scope {scope:?} at index {index}");
            Err(ClassifiedError::new(
                CONTEXT,
                ErrorKind::GapLimitReached,
                "the account reached its gap limit of single-use addresses; earlier ones must be paid and confirmed first",
            )
            .into())
        }
        Err(e) => Err(anyhow!(
            "Error while generating one-time-use address: {}",
            e
        )),
    }
}

#[cfg(test)]
mod tests;
