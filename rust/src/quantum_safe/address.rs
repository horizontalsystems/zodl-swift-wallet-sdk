//! The account's post-quantum P2SH address, which the wallet issues from the receivers librustzcash
//! stored when it set up the account (see [`super::provision_pq_receivers`]).
//!
//! The wallet cannot derive a post-quantum receiver on its own, so it issues an address only from a
//! receiver stored before. The address returned is the one the wallet last issued for the account;
//! the first call issues it.

use std::fmt;
use std::ops::RangeInclusive;

use zcash_client_backend::data_api::{WalletRead, WalletWrite};
use zcash_client_sqlite::error::SqliteClientError;
use zcash_keys::{
    address::UnifiedAddress,
    keys::{UnifiedAddressRequest, transparent::pq::PqKeyIndex},
};

use crate::error_report::{ClassifiedError, ErrorKind};

/// The `context` post-quantum address failures are classified under.
const CONTEXT: &str = "get_quantum_safe_address";

/// Why [`quantum_safe_address`] returned no address.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum QuantumSafeAddressError<DbE> {
    /// The wallet has no such account.
    UnknownAccount,
    /// The wallet knows no chain tip, as before its first scan, so it cannot issue an address: it
    /// records the chain tip at which each address is issued.
    ChainTipUnknown,
    /// The wallet stores no receiver at these key indices of the account's issue window, and every
    /// receiver it stores there is already issued. The account's post-quantum receivers must be set
    /// up from its seed first.
    NotProvisioned(RangeInclusive<PqKeyIndex>),
    /// Every receiver of the account's issue window, at these key indices, is already used, so the
    /// wallet has none left to issue.
    WindowFull(RangeInclusive<PqKeyIndex>),
    /// Reading or writing the wallet failed.
    Wallet(DbE),
}

impl From<SqliteClientError> for QuantumSafeAddressError<SqliteClientError> {
    /// Sorts a failure of either wallet call [`quantum_safe_address`] makes: the wallet's own
    /// refusals become their cases, and anything else stays a wallet failure.
    fn from(e: SqliteClientError) -> Self {
        match e {
            SqliteClientError::AccountUnknown => QuantumSafeAddressError::UnknownAccount,
            SqliteClientError::ChainHeightUnknown => QuantumSafeAddressError::ChainTipUnknown,
            SqliteClientError::PqReceiversNotProvisioned(missing) => {
                QuantumSafeAddressError::NotProvisioned(missing)
            }
            SqliteClientError::PqWindowFull(window) => QuantumSafeAddressError::WindowFull(window),
            other => QuantumSafeAddressError::Wallet(other),
        }
    }
}

impl<DbE> QuantumSafeAddressError<DbE>
where
    DbE: std::error::Error + Send + Sync + 'static,
{
    /// The error `zcashlc_get_quantum_safe_address` reports: an unknown account as
    /// [`ErrorKind::AccountNotFound`], a wallet that knows no chain tip as
    /// [`ErrorKind::ScanRequired`], the two refusals of the issue window as their own
    /// [`ClassifiedError`] kinds, and every read or write failure unclassified, which the error
    /// report redacts. No message carries an address.
    pub(crate) fn into_ffi_error(self) -> anyhow::Error {
        let classified = match self {
            QuantumSafeAddressError::UnknownAccount => ClassifiedError::new(
                CONTEXT,
                ErrorKind::AccountNotFound,
                "no account matches the supplied identifier",
            ),
            QuantumSafeAddressError::ChainTipUnknown => ClassifiedError::new(
                CONTEXT,
                ErrorKind::ScanRequired,
                "the wallet must sync before it can issue the account's post-quantum address",
            ),
            QuantumSafeAddressError::NotProvisioned(_) => ClassifiedError::new(
                CONTEXT,
                ErrorKind::QuantumSafeReceiversNotProvisioned,
                "the account's post-quantum receivers are not set up; set them up from its seed first",
            ),
            QuantumSafeAddressError::WindowFull(_) => ClassifiedError::new(
                CONTEXT,
                ErrorKind::QuantumSafeAddressWindowFull,
                "every post-quantum receiver of the issue window is already used; no address was issued",
            ),
            other => return anyhow::Error::from(other),
        };
        anyhow::Error::from(classified)
    }
}

impl<DbE: fmt::Display> fmt::Display for QuantumSafeAddressError<DbE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QuantumSafeAddressError::UnknownAccount => {
                write!(f, "The wallet has no such account.")
            }
            QuantumSafeAddressError::ChainTipUnknown => write!(
                f,
                "The wallet knows no chain tip yet; it must sync before it can issue a post-quantum address."
            ),
            QuantumSafeAddressError::NotProvisioned(missing) => write!(
                f,
                "The wallet stores no post-quantum receiver at key indices {} through {} of the issue window; the account's post-quantum receivers must be set up first.",
                missing.start().to_u32(),
                missing.end().to_u32()
            ),
            QuantumSafeAddressError::WindowFull(window) => write!(
                f,
                "Every post-quantum receiver of the issue window, key indices {} through {}, is already used; no address was issued.",
                window.start().to_u32(),
                window.end().to_u32()
            ),
            QuantumSafeAddressError::Wallet(e) => {
                write!(f, "Error while issuing the post-quantum address: {e}")
            }
        }
    }
}

impl<DbE: fmt::Debug + fmt::Display> std::error::Error for QuantumSafeAddressError<DbE> {}

/// Returns the post-quantum-only Unified Address of `account`: the one the wallet issued last, or,
/// when it has issued none, the one it issues now.
///
/// Issuing records the address as issued at the wallet's chain tip. Once one is issued, every
/// call returns that same address: nothing here issues another. The wallet issues an address only
/// from a stored receiver, so before librustzcash sets up the account's receivers (see
/// [`super::provision_pq_receivers`]) the call is refused as
/// [`QuantumSafeAddressError::NotProvisioned`]. A wallet that knows no chain tip, as before its
/// first scan, is refused as [`QuantumSafeAddressError::ChainTipUnknown`], and one whose issue
/// window has every receiver already used as [`QuantumSafeAddressError::WindowFull`]. The wallet
/// writes nothing when the call fails.
pub(crate) fn quantum_safe_address<DbT>(
    db: &mut DbT,
    account: <DbT as WalletRead>::AccountId,
) -> Result<UnifiedAddress, QuantumSafeAddressError<<DbT as WalletRead>::Error>>
where
    DbT: WalletRead<Error = SqliteClientError> + WalletWrite,
{
    if let Some(issued) =
        db.get_last_generated_address_matching(account, UnifiedAddressRequest::PQ_P2SH_ONLY)?
    {
        return Ok(issued);
    }

    // `None` means the wallet has no such account.
    db.get_next_available_address(account, UnifiedAddressRequest::PQ_P2SH_ONLY)?
        .map(|(address, _)| address)
        .ok_or(QuantumSafeAddressError::UnknownAccount)
}

#[cfg(test)]
mod tests;
