//! The signer of a seed-derived account's post-quantum coins, as specified in [ZIP 333].
//!
//! A transaction that spends a post-quantum coin needs the post-quantum key of the coin's
//! receiver, and only the account's seed derives it. [`spending_keys`] builds a signer from the
//! seed for one call, registers the key of every post-quantum receiver the wallet holds for the
//! account, and attaches the signer to the account's spending key. The signer is dropped with the
//! spending keys, and the seed with it.
//!
//! [ZIP 333]: https://zips.z.cash/zip-0333

use std::fmt;

use secrecy::{ExposeSecret, SecretVec};
use tracing::debug;
use transparent::bundle::pq::{
    Scheme,
    bonsai::{KeyMode, PublicKey},
};
use zcash_client_backend::data_api::{Account, AccountSource, WalletRead, wallet::SpendingKeys};
use zcash_keys::keys::{
    UnifiedSpendingKey,
    transparent::pq::{PqDerivationError, PqKeyIndex, PqKeyOrigin, SeedPqSigner},
};
use zcash_protocol::consensus::Parameters;
use zip32::fingerprint::SeedFingerprint;

use crate::error_report::{ClassifiedError, ErrorKind};

/// Why [`seed_account_index`] refused a seed for an account.
#[derive(Debug)]
#[non_exhaustive]
pub(super) enum SeedAccountError<DbE> {
    /// Reading the account from the wallet failed.
    AccountRead(DbE),
    /// The wallet has no such account.
    UnknownAccount,
    /// The account is not derived from a seed (a Ledger, Keystone or view-only account).
    NotSeedDerived,
    /// The seed is not the one the account was derived from, or is not a ZIP 32 seed at all.
    SeedMismatch,
}

impl<DbE: fmt::Display> fmt::Display for SeedAccountError<DbE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SeedAccountError::AccountRead(e) => write!(f, "Error while fetching the account: {e}"),
            SeedAccountError::UnknownAccount => write!(f, "The wallet has no such account."),
            SeedAccountError::NotSeedDerived => {
                write!(f, "The account is not derived from a seed.")
            }
            SeedAccountError::SeedMismatch => {
                write!(f, "The seed is not the one the account was derived from.")
            }
        }
    }
}

impl<DbE: fmt::Debug + fmt::Display> std::error::Error for SeedAccountError<DbE> {}

/// Returns the ZIP 32 index of `account`, once `seed` is known to be the seed the account was
/// derived from.
///
/// The seed is compared with the account's seed fingerprint before anything is derived from it. A
/// seed that does not match, or is not a ZIP 32 seed at all, is refused as
/// [`SeedAccountError::SeedMismatch`].
pub(super) fn seed_account_index<DbT>(
    db: &DbT,
    account: <DbT as WalletRead>::AccountId,
    seed: &SecretVec<u8>,
) -> Result<zip32::AccountId, SeedAccountError<<DbT as WalletRead>::Error>>
where
    DbT: WalletRead,
{
    let stored_account = db
        .get_account(account)
        .map_err(SeedAccountError::AccountRead)?
        .ok_or(SeedAccountError::UnknownAccount)?;
    let AccountSource::Derived { derivation, .. } = stored_account.source() else {
        return Err(SeedAccountError::NotSeedDerived);
    };
    match SeedFingerprint::from_seed(seed.expose_secret()) {
        Some(given) if &given == derivation.seed_fingerprint() => Ok(derivation.account_index()),
        _ => Err(SeedAccountError::SeedMismatch),
    }
}

/// The origin of the key at `index` of the account at ZIP 32 index `account_index`: the external
/// scope, the Bonsai scheme and the regular key mode, as the wallet's post-quantum receivers are
/// derived.
pub(super) fn zip333_origin<P: Parameters>(
    params: &P,
    account_index: zip32::AccountId,
    index: PqKeyIndex,
) -> PqKeyOrigin {
    PqKeyOrigin::zip333(
        params.network_type(),
        account_index,
        zip32::Scope::External,
        index,
        Scheme::BONSAI,
        KeyMode::default(),
    )
}

/// The key of one post-quantum receiver the wallet holds for an account.
pub(super) struct StoredReceiverKey {
    index: PqKeyIndex,
    origin: PqKeyOrigin,
    public_key: PublicKey,
}

impl StoredReceiverKey {
    /// The key index of the receiver.
    pub(super) fn index(&self) -> PqKeyIndex {
        self.index
    }

    /// The public key, to which the receiver commits.
    pub(super) fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
}

/// Why [`stored_receiver_keys`] could not derive the keys of an account's receivers.
#[derive(Debug)]
#[non_exhaustive]
pub(super) enum StoredKeysError<DbE> {
    /// Reading a receiver from the wallet failed.
    ReceiverRead(DbE),
    /// librustzcash refuses to derive one of the keys.
    Derivation(PqDerivationError),
}

impl<DbE: fmt::Display> fmt::Display for StoredKeysError<DbE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoredKeysError::ReceiverRead(e) => {
                write!(f, "Error while reading a post-quantum receiver: {e}")
            }
            StoredKeysError::Derivation(e) => {
                write!(f, "Post-quantum key derivation was refused: {e}")
            }
        }
    }
}

impl<DbE: fmt::Debug + fmt::Display> std::error::Error for StoredKeysError<DbE> {}

/// Derives with `signer` the key of every post-quantum receiver the wallet holds for `account`,
/// whose ZIP 32 index is `account_index`, in key index order.
///
/// The wallet stores an account's receivers at consecutive key indices from 0, so the keys are
/// those of index 0 onwards, up to the first index the wallet holds no receiver for.
pub(super) fn stored_receiver_keys<DbT, P>(
    db: &DbT,
    params: &P,
    account: <DbT as WalletRead>::AccountId,
    account_index: zip32::AccountId,
    signer: &SeedPqSigner,
) -> Result<Vec<StoredReceiverKey>, StoredKeysError<<DbT as WalletRead>::Error>>
where
    DbT: WalletRead,
    <DbT as WalletRead>::AccountId: Copy,
    P: Parameters,
{
    let mut keys = Vec::new();
    let mut next = Some(PqKeyIndex::ZERO);
    while let Some(index) = next {
        if db
            .get_pq_receiver_for_index(account, index)
            .map_err(StoredKeysError::ReceiverRead)?
            .is_none()
        {
            break;
        }
        let origin = zip333_origin(params, account_index, index);
        let public_key = signer
            .public_key(&origin)
            .map_err(StoredKeysError::Derivation)?;
        keys.push(StoredReceiverKey {
            index,
            origin,
            public_key,
        });
        next = index.to_u32().checked_add(1).and_then(PqKeyIndex::from_u32);
    }
    Ok(keys)
}

/// Why [`pq_signer`] built no signer.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum PqSignerError<DbE> {
    /// Reading the account from the wallet failed.
    AccountRead(DbE),
    /// The wallet has no account for the spending key.
    UnknownAccount,
    /// The account is not derived from a seed (a Ledger, Keystone or view-only account), so no
    /// seed can sign for its post-quantum coins.
    NotSeedDerived,
    /// The seed is not the one the account was derived from, or is not a ZIP 32 seed at all.
    /// Nothing was derived.
    SeedMismatch,
    /// librustzcash refuses to derive the account's keys.
    Derivation(PqDerivationError),
    /// Reading the account's post-quantum receivers failed.
    ReceiverRead(DbE),
}

impl<DbE> From<SeedAccountError<DbE>> for PqSignerError<DbE> {
    fn from(e: SeedAccountError<DbE>) -> Self {
        match e {
            SeedAccountError::AccountRead(e) => PqSignerError::AccountRead(e),
            SeedAccountError::UnknownAccount => PqSignerError::UnknownAccount,
            SeedAccountError::NotSeedDerived => PqSignerError::NotSeedDerived,
            SeedAccountError::SeedMismatch => PqSignerError::SeedMismatch,
        }
    }
}

impl<DbE> From<StoredKeysError<DbE>> for PqSignerError<DbE> {
    fn from(e: StoredKeysError<DbE>) -> Self {
        match e {
            StoredKeysError::ReceiverRead(e) => PqSignerError::ReceiverRead(e),
            StoredKeysError::Derivation(e) => PqSignerError::Derivation(e),
        }
    }
}

impl<DbE> PqSignerError<DbE>
where
    DbE: std::error::Error + Send + Sync + 'static,
{
    /// The error a transaction-creating FFI under `context` reports: an unknown account as
    /// [`ErrorKind::AccountNotFound`], the three refusals the wallet can act on as their own
    /// [`ClassifiedError`] kinds, and every read failure unclassified, which the error report
    /// redacts. No message carries the seed.
    pub(crate) fn into_ffi_error(self, context: &'static str) -> anyhow::Error {
        let classified = match self {
            PqSignerError::UnknownAccount => ClassifiedError::new(
                context,
                ErrorKind::AccountNotFound,
                "no account matches the supplied spending key",
            ),
            PqSignerError::NotSeedDerived => ClassifiedError::new(
                context,
                ErrorKind::QuantumSafeAccountNotSeedDerived,
                "the account is not derived from a seed, so no seed can sign for its post-quantum funds",
            ),
            PqSignerError::SeedMismatch => ClassifiedError::new(
                context,
                ErrorKind::QuantumSafeSeedMismatch,
                "the seed is not the one the account was derived from",
            ),
            PqSignerError::Derivation(e) => {
                // The classified message drops which refusal it was, so the refusal is logged on the
                // device, as unclassified errors are. It names the refusal only, never the seed.
                debug!("{context}: post-quantum key derivation refused: {e}");
                ClassifiedError::new(
                    context,
                    ErrorKind::QuantumSafeDerivationRefused,
                    "post-quantum key derivation is refused for this account on this network",
                )
            }
            other => return anyhow::Error::from(other),
        };
        anyhow::Error::from(classified)
    }
}

impl<DbE: fmt::Display> fmt::Display for PqSignerError<DbE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PqSignerError::AccountRead(e) => write!(f, "Error while fetching the account: {e}"),
            PqSignerError::UnknownAccount => {
                write!(f, "The wallet has no account for the spending key.")
            }
            PqSignerError::NotSeedDerived => write!(
                f,
                "The account is not derived from a seed, so no seed can sign for its post-quantum funds."
            ),
            PqSignerError::SeedMismatch => {
                write!(f, "The seed is not the one the account was derived from.")
            }
            PqSignerError::Derivation(e) => {
                write!(f, "Post-quantum key derivation was refused: {e}")
            }
            PqSignerError::ReceiverRead(e) => write!(
                f,
                "Error while reading the account's post-quantum receivers: {e}"
            ),
        }
    }
}

impl<DbE: fmt::Debug + fmt::Display> std::error::Error for PqSignerError<DbE> {}

/// Builds the post-quantum signer of `account` from `seed`, with the key of every post-quantum
/// receiver the wallet holds for the account registered.
///
/// The seed must be the one the account was derived from. It is compared with the account's seed
/// fingerprint before anything is derived, and a seed that does not match, or is not a ZIP 32 seed
/// at all, is refused as [`PqSignerError::SeedMismatch`]. Each key is derived at the account's
/// ZIP 32 index on `params`' network, in the external scope, with the Bonsai scheme in the regular
/// key mode, as [`super::provision_pq_receivers`] derives the receivers.
pub(crate) fn pq_signer<DbT, P>(
    db: &DbT,
    params: &P,
    account: <DbT as WalletRead>::AccountId,
    seed: SecretVec<u8>,
) -> Result<SeedPqSigner, PqSignerError<<DbT as WalletRead>::Error>>
where
    DbT: WalletRead,
    <DbT as WalletRead>::AccountId: Copy,
    P: Parameters,
{
    let account_index = seed_account_index(db, account, &seed)?;
    let mut signer = SeedPqSigner::new(seed).map_err(PqSignerError::Derivation)?;
    for key in stored_receiver_keys(db, params, account, account_index, &signer)? {
        signer.register(key.origin, key.public_key);
    }
    Ok(signer)
}

/// The keys a transaction-creating call spends with: `usk`, and, when `seed` is given, the
/// post-quantum signer of the account `usk` belongs to, from [`pq_signer`].
///
/// Without a seed the keys have no post-quantum signer, and creating a transaction that spends a
/// post-quantum coin fails. The signer holds the seed, and both are dropped with the returned keys;
/// nothing stores the seed.
pub(crate) fn spending_keys<DbT, P>(
    db: &DbT,
    params: &P,
    usk: UnifiedSpendingKey,
    seed: Option<SecretVec<u8>>,
) -> Result<SpendingKeys, PqSignerError<<DbT as WalletRead>::Error>>
where
    DbT: WalletRead,
    <DbT as WalletRead>::AccountId: Copy,
    P: Parameters,
{
    let Some(seed) = seed else {
        return Ok(SpendingKeys::from_unified_spending_key(usk));
    };
    let account = db
        .get_account_for_ufvk(&usk.to_unified_full_viewing_key())
        .map_err(PqSignerError::AccountRead)?
        .ok_or(PqSignerError::UnknownAccount)?
        .id();
    let signer = pq_signer(db, params, account, seed)?;
    Ok(SpendingKeys::from_unified_spending_key(usk).with_pq_signer(signer))
}
