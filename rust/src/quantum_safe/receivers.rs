//! Setting up an account's post-quantum P2SH receivers from its seed, as specified in [ZIP 333].
//!
//! No party can derive a post-quantum public key from public data, so the wallet holds only the
//! receivers its signer gives it. This module is that signer for a seed-derived account: it checks
//! the seed against the account, asks the wallet which receivers it lacks, derives them from the
//! seed and stores them, then registers the public key of every receiver the account has, so that
//! the wallet can spend the coins they receive.
//!
//! [ZIP 333]: https://zips.z.cash/zip-0333

use std::fmt;
use std::ops::RangeInclusive;

use secrecy::SecretVec;
use tracing::debug;
use transparent::bundle::pq::bonsai::KeyMode;
use zcash_client_backend::data_api::{WalletRead, WalletWrite};
use zcash_keys::keys::transparent::pq::{PqDerivationError, PqKeyIndex, SeedPqSigner, pq_receiver};
use zcash_protocol::consensus::Parameters;

use super::signer::{
    SeedAccountError, StoredKeysError, seed_account_index, stored_receiver_keys, zip333_origin,
};
use crate::error_report::{ClassifiedError, ErrorKind};

/// The `context` post-quantum receiver failures are classified under.
const CONTEXT: &str = "provision_pq_receivers";

/// What [`provision_pq_receivers`] did: which receivers it stored, and which keys it registered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProvisionOutcome {
    stored: StoredReceivers,
    registered: RegisteredKeys,
}

impl ProvisionOutcome {
    /// The receivers the call stored.
    pub(crate) fn stored(&self) -> &StoredReceivers {
        &self.stored
    }

    /// The keys the call registered.
    pub(crate) fn registered(&self) -> &RegisteredKeys {
        &self.registered
    }
}

/// The receivers [`provision_pq_receivers`] stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StoredReceivers {
    /// The wallet already held every receiver it requests, so none was derived or stored.
    NothingMissing,
    /// The receivers the wallet lacked, at these key indices, were derived and stored.
    Stored(KeyIndices),
}

/// The spending keys [`provision_pq_receivers`] registered with the wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RegisteredKeys {
    /// The wallet holds no receiver for the account, so there was no key to register.
    NoReceivers,
    /// The keys of the receivers at these key indices, every receiver the account has, were
    /// registered.
    Registered(KeyIndices),
}

/// A range of consecutive key indices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyIndices {
    range: RangeInclusive<PqKeyIndex>,
}

impl KeyIndices {
    /// The key indices, first and last included.
    pub(crate) fn range(&self) -> &RangeInclusive<PqKeyIndex> {
        &self.range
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
    /// librustzcash refuses to derive the account's keys.
    Derivation(PqDerivationError),
    /// Reading which receivers the wallet lacks failed.
    RequestRead(DbE),
    /// Storing the derived receivers failed.
    Store(DbE),
    /// Reading the account's stored receivers failed.
    ReceiverRead(DbE),
    /// Registering the key of a stored receiver failed.
    Register(DbE),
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

impl<DbE> From<StoredKeysError<DbE>> for ProvisionReceiversError<DbE> {
    fn from(e: StoredKeysError<DbE>) -> Self {
        match e {
            StoredKeysError::ReceiverRead(e) => ProvisionReceiversError::ReceiverRead(e),
            StoredKeysError::Derivation(e) => ProvisionReceiversError::Derivation(e),
        }
    }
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
            ProvisionReceiversError::ReceiverRead(e) => {
                write!(f, "Error while reading a post-quantum receiver: {e}")
            }
            ProvisionReceiversError::Register(e) => write!(
                f,
                "Error while registering a post-quantum spending key: {e}"
            ),
        }
    }
}

impl<DbE: fmt::Debug + fmt::Display> std::error::Error for ProvisionReceiversError<DbE> {}

/// Sets up the post-quantum P2SH receivers of `account` from `seed`: derives each receiver the
/// wallet requests and stores them, so that the wallet can issue the account's post-quantum
/// addresses, then registers the key of every receiver the account has, so that the wallet can
/// spend the coins they receive.
///
/// The seed must be the one the account was derived from. It is compared with the account's seed
/// fingerprint before the wallet is asked which receivers it lacks and before anything is derived,
/// and a seed that does not match, or is not a ZIP 32 seed at all, is refused as
/// [`ProvisionReceiversError::SeedMismatch`]. One signer is built from `seed` and derives every
/// requested receiver at the account's ZIP 32 index on `params`' network, in the external scope,
/// with the Bonsai scheme in the regular key mode. All of them are stored together, at the key
/// indices the wallet requested.
///
/// Calling this again is harmless: the wallet requests only the receivers it lacks, and stores
/// nothing when it lacks none. Every call registers the keys again, including those of receivers
/// an earlier call stored, and the wallet accepts a key it already holds.
// UPSTREAM(lrz): the wallet stores an account's post-quantum receivers itself once the seed is available (zcash/librustzcash#3703, #3707)
pub(crate) fn provision_pq_receivers<DbT, P>(
    db: &mut DbT,
    params: &P,
    account: <DbT as WalletRead>::AccountId,
    seed: SecretVec<u8>,
) -> Result<ProvisionOutcome, ProvisionReceiversError<<DbT as WalletRead>::Error>>
where
    DbT: WalletRead + WalletWrite,
    <DbT as WalletRead>::AccountId: Copy,
    P: Parameters,
{
    let account_index = seed_account_index(db, account, &seed)?;
    let request = db
        .pq_p2sh_receiver_request(account)
        .map_err(ProvisionReceiversError::RequestRead)?;
    let signer = SeedPqSigner::new(seed).map_err(ProvisionReceiversError::Derivation)?;

    let stored = match request {
        None => StoredReceivers::NothingMissing,
        Some(request) => {
            let indices = request.indices().clone();
            let mut receivers = Vec::new();
            for index in key_indices(&indices) {
                let public_key = signer
                    .public_key(&zip333_origin(params, account_index, index))
                    .map_err(ProvisionReceiversError::Derivation)?;
                receivers.push(pq_receiver(&public_key));
            }
            db.store_pq_p2sh_receivers(account, *indices.start(), &receivers)
                .map_err(ProvisionReceiversError::Store)?;
            StoredReceivers::Stored(KeyIndices { range: indices })
        }
    };

    let registered = register_pq_spending_keys(db, params, account, account_index, &signer)?;
    Ok(ProvisionOutcome { stored, registered })
}

/// Registers with the wallet the key of every post-quantum receiver it holds for `account`, whose
/// ZIP 32 index is `account_index`, each derived by `signer` in the regular key mode.
///
/// The wallet checks that each key commits to the receiver at its index, and accepts again a key
/// it already holds.
fn register_pq_spending_keys<DbT, P>(
    db: &mut DbT,
    params: &P,
    account: <DbT as WalletRead>::AccountId,
    account_index: zip32::AccountId,
    signer: &SeedPqSigner,
) -> Result<RegisteredKeys, ProvisionReceiversError<<DbT as WalletRead>::Error>>
where
    DbT: WalletRead + WalletWrite,
    <DbT as WalletRead>::AccountId: Copy,
    P: Parameters,
{
    let keys = stored_receiver_keys(db, params, account, account_index, signer)?;
    for key in &keys {
        db.register_pq_spending_key(account, key.index(), *key.public_key(), KeyMode::default())
            .map_err(ProvisionReceiversError::Register)?;
    }
    Ok(match (keys.first(), keys.last()) {
        (Some(first), Some(last)) => RegisteredKeys::Registered(KeyIndices {
            range: first.index()..=last.index(),
        }),
        _ => RegisteredKeys::NoReceivers,
    })
}

/// The key indices of `range`, in order.
fn key_indices(range: &RangeInclusive<PqKeyIndex>) -> impl Iterator<Item = PqKeyIndex> + use<> {
    // Every integer between two key indices is itself below 2^31, so `from_u32` accepts each one
    // and `filter_map` drops none.
    (range.start().to_u32()..=range.end().to_u32()).filter_map(PqKeyIndex::from_u32)
}

#[cfg(test)]
mod tests;
