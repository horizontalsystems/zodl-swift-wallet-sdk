//! Setting up an account's post-quantum P2SH receivers from its seed, as specified in [ZIP 333].
//!
//! No party can derive a post-quantum public key from public data, so the wallet holds only the
//! receivers its signer gives it. This module is that signer for a seed-derived account: it checks
//! the seed against the account, asks the wallet which receivers it lacks, derives them from the
//! seed and stores them.
//!
//! [ZIP 333]: https://zips.z.cash/zip-0333

use std::fmt;
use std::ops::RangeInclusive;

use secrecy::{ExposeSecret, SecretVec};
use tracing::debug;
use transparent::bundle::pq::{Scheme, bonsai::KeyMode};
use zcash_client_backend::data_api::{Account, AccountSource, WalletRead, WalletWrite};
use zcash_keys::keys::transparent::pq::{
    PqDerivationError, PqKeyIndex, PqKeyOrigin, SeedPqSigner, pq_receiver,
};
use zcash_protocol::consensus::Parameters;
use zip32::fingerprint::SeedFingerprint;

use crate::error_report::{ClassifiedError, ErrorKind};

/// The `context` post-quantum receiver failures are classified under.
const CONTEXT: &str = "provision_pq_receivers";

/// What [`provision_pq_receivers`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProvisionOutcome {
    /// The wallet already held every receiver it requests, so nothing was derived or stored.
    NothingMissing,
    /// The receivers the wallet lacked were derived and stored.
    Stored(StoredReceivers),
}

/// The receivers [`provision_pq_receivers`] stored: those at a range of consecutive key indices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StoredReceivers {
    indices: RangeInclusive<PqKeyIndex>,
}

impl StoredReceivers {
    /// The key indices whose receivers were stored.
    pub(crate) fn indices(&self) -> &RangeInclusive<PqKeyIndex> {
        &self.indices
    }
}

/// Why [`provision_pq_receivers`] did not set up the account's receivers.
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
    /// Nothing was derived.
    SeedMismatch,
    /// ZIP 333 refuses to derive the account's keys, as on mainnet while its constants are
    /// provisional.
    Derivation(PqDerivationError),
    /// Reading which receivers the wallet lacks failed.
    RequestRead(DbE),
    /// Storing the derived receivers failed.
    Store(DbE),
}

impl<DbE> ProvisionReceiversError<DbE>
where
    DbE: std::error::Error + Send + Sync + 'static,
{
    /// The error `zcashlc_provision_pq_receivers` reports: an unknown account as
    /// [`ErrorKind::AccountNotFound`], the three refusals the wallet can act on as their own
    /// [`ClassifiedError`] kinds, and every read or storage failure unclassified, which the error
    /// report redacts. No message carries the seed.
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
            ProvisionReceiversError::Derivation(e) => {
                // The classified message drops which refusal it was, so the refusal is logged on the
                // device, as unclassified errors are. It names the refusal only, never the seed.
                debug!("{CONTEXT}: post-quantum key derivation refused: {e}");
                ClassifiedError::new(
                    CONTEXT,
                    ErrorKind::QuantumSafeDerivationRefused,
                    "post-quantum key derivation is refused for this account on this network",
                )
            }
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
            ProvisionReceiversError::Derivation(e) => {
                write!(f, "Post-quantum key derivation was refused: {e}")
            }
            ProvisionReceiversError::RequestRead(e) => write!(
                f,
                "Error while reading which post-quantum receivers the wallet lacks: {e}"
            ),
            ProvisionReceiversError::Store(e) => {
                write!(f, "Error while storing post-quantum receivers: {e}")
            }
        }
    }
}

impl<DbE: fmt::Debug + fmt::Display> std::error::Error for ProvisionReceiversError<DbE> {}

/// Sets up the post-quantum P2SH receivers of `account` from `seed`: derives each receiver the
/// wallet requests and stores them, so that the wallet can issue the account's post-quantum
/// addresses.
///
/// The seed must be the one the account was derived from. It is compared with the account's seed
/// fingerprint before the wallet is asked which receivers it lacks and before anything is derived,
/// and a seed that does not match, or is not a ZIP 32 seed at all, is refused as
/// [`ProvisionReceiversError::SeedMismatch`]. One signer is built from `seed` and derives every
/// requested receiver at the account's ZIP 32 index on `params`' network, in the external scope,
/// with the Bonsai scheme in the regular key mode. All of them are stored together, at the key
/// indices the wallet requested.
///
/// Calling this again is harmless: the wallet requests only the receivers it lacks, and when it
/// lacks none the call returns [`ProvisionOutcome::NothingMissing`] without building a signer.
pub(crate) fn provision_pq_receivers<DbT, P>(
    db: &mut DbT,
    params: &P,
    account: <DbT as WalletRead>::AccountId,
    seed: SecretVec<u8>,
) -> Result<ProvisionOutcome, ProvisionReceiversError<<DbT as WalletRead>::Error>>
where
    DbT: WalletRead + WalletWrite,
    P: Parameters,
{
    let stored_account = db
        .get_account(account)
        .map_err(ProvisionReceiversError::AccountRead)?
        .ok_or(ProvisionReceiversError::UnknownAccount)?;
    let AccountSource::Derived { derivation, .. } = stored_account.source() else {
        return Err(ProvisionReceiversError::NotSeedDerived);
    };
    match SeedFingerprint::from_seed(seed.expose_secret()) {
        Some(given) if &given == derivation.seed_fingerprint() => {}
        _ => return Err(ProvisionReceiversError::SeedMismatch),
    }
    let account_index = derivation.account_index();

    let Some(request) = db
        .pq_p2sh_receiver_request(account)
        .map_err(ProvisionReceiversError::RequestRead)?
    else {
        return Ok(ProvisionOutcome::NothingMissing);
    };
    let indices = request.indices().clone();

    let signer = SeedPqSigner::new(seed).map_err(ProvisionReceiversError::Derivation)?;
    let mut receivers = Vec::new();
    for index in key_indices(&indices) {
        let origin = PqKeyOrigin::new(
            params.network_type(),
            account_index,
            zip32::Scope::External,
            index,
            Scheme::BONSAI,
            KeyMode::default(),
        );
        let public_key = signer
            .public_key(&origin)
            .map_err(ProvisionReceiversError::Derivation)?;
        receivers.push(pq_receiver(&public_key));
    }

    db.store_pq_p2sh_receivers(account, *indices.start(), &receivers)
        .map_err(ProvisionReceiversError::Store)?;
    Ok(ProvisionOutcome::Stored(StoredReceivers { indices }))
}

/// The key indices of `range`, in order.
fn key_indices(range: &RangeInclusive<PqKeyIndex>) -> impl Iterator<Item = PqKeyIndex> + use<> {
    // Every integer between two key indices is itself below 2^31, so `from_u32` accepts each one
    // and `filter_map` drops none.
    (range.start().to_u32()..=range.end().to_u32()).filter_map(PqKeyIndex::from_u32)
}

#[cfg(test)]
mod tests;
