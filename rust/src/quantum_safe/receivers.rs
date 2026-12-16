//! Setting up an account's post-quantum P2SH receiver from its seed, as specified in [ZIP 333].
//!
//! No party can derive a post-quantum public key from public data, so only the holder of the seed
//! can set up an account's receivers. librustzcash does it itself whenever it opens the wallet
//! with the seed and whenever it creates an account from the seed: for each account the seed
//! derives, it stores the receivers the account requests, key index 0 under ZIP 333's window of
//! one, and registers their public keys, so that the wallet can spend the coins they receive.
//! [`provision_pq_receivers`] asks it to do so for a wallet that was opened without the seed, after
//! checking the seed against the account, and then checks that the account holds its receiver.
//!
//! [ZIP 333]: https://zips.z.cash/zip-0333

use std::fmt;

use schemerz::MigratorError;
use secrecy::SecretVec;
use transparent::bundle::pq::bonsai::PublicKey;
use uuid::Uuid;
use zcash_client_backend::data_api::WalletRead;
use zcash_client_sqlite::{
    AccountUuid, WalletDb, error::SqliteClientError, util::Clock,
    wallet::init::WalletMigrationError,
};
use zcash_keys::keys::transparent::pq::{PqKeyIndex, PqKeyOrigin};
use zcash_protocol::consensus::Parameters;

use super::signer::{SeedAccountError, seed_account_index};
use crate::error_report::{ClassifiedError, ErrorKind};
use crate::ext_schema::wallet_migrator;

/// The `context` post-quantum receiver failures are classified under.
const CONTEXT: &str = "provision_pq_receivers";

/// Why [`provision_pq_receivers`] did not set up the account's receiver.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum ProvisionReceiversError<DbE> {
    /// Reading the account from the wallet failed.
    AccountRead(DbE),
    /// The wallet has no such account.
    UnknownAccount,
    /// The account is not derived from a seed (a Ledger, Keystone or view-only account), so no
    /// seed can derive its receivers.
    NotSeedDerived,
    /// The seed is not the one the account was derived from, or is not a ZIP 32 seed at all.
    /// librustzcash was not asked to set anything up.
    SeedMismatch,
    /// librustzcash failed to open the wallet with the seed, which sets up the receivers of every
    /// account the seed derives. A key it cannot derive is among these failures: librustzcash
    /// reports it as a migration error.
    Setup(MigratorError<Uuid, WalletMigrationError>),
    /// Reading the account's registered post-quantum keys failed.
    OriginsRead(DbE),
    /// librustzcash opened the wallet with the seed, yet the account holds no receiver with a
    /// registered key at key index 0.
    NotSetUp,
}

impl<DbE> From<SeedAccountError<DbE>> for ProvisionReceiversError<DbE> {
    fn from(e: SeedAccountError<DbE>) -> Self {
        match e {
            SeedAccountError::AccountRead(e) => ProvisionReceiversError::AccountRead(e),
            SeedAccountError::UnknownAccount => ProvisionReceiversError::UnknownAccount,
            SeedAccountError::NotSeedDerived => ProvisionReceiversError::NotSeedDerived,
            SeedAccountError::SeedMismatch => ProvisionReceiversError::SeedMismatch,
        }
    }
}

impl<DbE> From<FirstReceiverError> for ProvisionReceiversError<DbE> {
    fn from(e: FirstReceiverError) -> Self {
        match e {
            FirstReceiverError::NotSetUp => ProvisionReceiversError::NotSetUp,
        }
    }
}

impl<DbE> ProvisionReceiversError<DbE>
where
    DbE: std::error::Error + Send + Sync + 'static,
{
    /// The error `zcashlc_provision_pq_receivers` reports: an unknown account as
    /// [`ErrorKind::AccountNotFound`], the three refusals the wallet can act on as their own
    /// [`ClassifiedError`] kinds, and every failure of the wallet or of librustzcash's setup
    /// unclassified, which the error report redacts. No message carries the seed.
    pub(crate) fn into_ffi_error(self) -> anyhow::Error {
        let classified = match self {
            ProvisionReceiversError::UnknownAccount => ClassifiedError::new(
                CONTEXT,
                ErrorKind::AccountNotFound,
                "no account matches the supplied identifier",
            ),
            ProvisionReceiversError::NotSeedDerived => ClassifiedError::new(
                CONTEXT,
                ErrorKind::QuantumSafeAccountNotSeedDerived,
                "the account is not derived from a seed, so no seed can derive its post-quantum receivers",
            ),
            ProvisionReceiversError::SeedMismatch => ClassifiedError::new(
                CONTEXT,
                ErrorKind::QuantumSafeSeedMismatch,
                "the seed is not the one the account was derived from",
            ),
            ProvisionReceiversError::NotSetUp => ClassifiedError::new(
                CONTEXT,
                ErrorKind::QuantumSafeDerivationRefused,
                "the account's post-quantum receiver could not be set up",
            ),
            other => return anyhow::Error::from(other),
        };
        anyhow::Error::from(classified)
    }
}

impl<DbE: fmt::Display> fmt::Display for ProvisionReceiversError<DbE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProvisionReceiversError::AccountRead(e) => {
                write!(f, "Error while fetching the account: {e}")
            }
            ProvisionReceiversError::UnknownAccount => {
                write!(f, "The wallet has no such account.")
            }
            ProvisionReceiversError::NotSeedDerived => write!(
                f,
                "The account is not derived from a seed, so no seed can derive its post-quantum receivers."
            ),
            ProvisionReceiversError::SeedMismatch => {
                write!(f, "The seed is not the one the account was derived from.")
            }
            // The migrator's error names its cause only through `source`, so the cause is this
            // error's source rather than part of its message.
            ProvisionReceiversError::Setup(_) => write!(
                f,
                "Error while setting up the post-quantum receivers of the accounts the seed derives"
            ),
            ProvisionReceiversError::OriginsRead(e) => write!(
                f,
                "Error while reading the account's post-quantum spending keys: {e}"
            ),
            ProvisionReceiversError::NotSetUp => write!(
                f,
                "The account's post-quantum receiver could not be set up."
            ),
        }
    }
}

impl<DbE: fmt::Debug + fmt::Display> std::error::Error for ProvisionReceiversError<DbE> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ProvisionReceiversError::Setup(e) => Some(e),
            _ => None,
        }
    }
}

/// Why [`first_receiver_set_up`] found an account's receiver not set up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum FirstReceiverError {
    /// None of the account's registered post-quantum keys is at key index 0.
    NotSetUp,
}

impl fmt::Display for FirstReceiverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FirstReceiverError::NotSetUp => write!(
                f,
                "The account has no registered post-quantum key at key index 0."
            ),
        }
    }
}

impl std::error::Error for FirstReceiverError {}

/// Checks that an account whose registered post-quantum keys are `origins`, as
/// `WalletRead::get_pq_spending_key_origins` lists them, holds its receiver at key index 0 with its
/// key: the receiver librustzcash sets up under ZIP 333's window of one.
fn first_receiver_set_up(origins: &[(PublicKey, PqKeyOrigin)]) -> Result<(), FirstReceiverError> {
    if origins
        .iter()
        .any(|(_, origin)| origin.index() == PqKeyIndex::ZERO)
    {
        Ok(())
    } else {
        Err(FirstReceiverError::NotSetUp)
    }
}

/// Sets up the post-quantum P2SH receiver of `account` from `seed`, for a wallet that was opened
/// without the seed.
///
/// The seed must be the one the account was derived from. It is compared with the account's seed
/// fingerprint first, and a seed that does not match, or is not a ZIP 32 seed at all, is refused as
/// [`ProvisionReceiversError::SeedMismatch`] before librustzcash is asked to set up anything. With
/// a matching seed, librustzcash opens the wallet through the migrator the SDK opens it with,
/// [`wallet_migrator`], given the seed. On a migrated database that runs no migration; it stores
/// the receiver each account the seed derives requests, and registers its public key. Last, the
/// account must hold its receiver at key index 0 with a registered key; an account that does not
/// is refused as [`ProvisionReceiversError::NotSetUp`].
///
/// Calling this again is harmless: librustzcash stores only the receivers an account lacks, and
/// nothing when it lacks none.
pub(crate) fn provision_pq_receivers<P, CL, R>(
    db: &mut WalletDb<rusqlite::Connection, P, CL, R>,
    account: AccountUuid,
    seed: SecretVec<u8>,
) -> Result<(), ProvisionReceiversError<SqliteClientError>>
where
    P: Parameters + 'static,
    CL: Clock + Clone + 'static,
    R: rand::Rng + Clone + 'static,
{
    seed_account_index(&*db, account, &seed)?;
    wallet_migrator()
        .with_seed(seed)
        .init_or_migrate(db)
        .map_err(ProvisionReceiversError::Setup)?;
    let origins = db
        .get_pq_spending_key_origins(account)
        .map_err(ProvisionReceiversError::OriginsRead)?;
    first_receiver_set_up(&origins)?;
    Ok(())
}

#[cfg(test)]
mod tests;
