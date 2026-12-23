//! Locking and unlocking the balance a migration leaves behind, one shielded pool at a time.

use rand::Rng;
use zcash_client_backend::{
    data_api::{
        InputSource, OutputLockStore,
        locking::LockError,
        wallet::{
            TargetHeight,
            input_selection::{LockFilter, LockedInputPolicy},
        },
    },
    wallet::{LockOwner, OutputRef},
};
use zcash_client_sqlite::{AccountUuid, WalletDb, error::SqliteClientError, util::Clock};
use zcash_protocol::{
    PoolType, ShieldedPool,
    consensus::{self, BlockHeight},
    value::{BalanceError, Zatoshis},
};

use crate::ffi;

/// The fixed second half of [`residual_lock_owner`]. Wallets hold locks under it, so changing
/// it would leave those locks with no way to release them.
const RESIDUAL_LOCK_TAG: [u8; 16] = *b"zodl.residual.lk";

/// The lock expiry that no chain height reaches, so only an explicit unlock releases the lock.
const RESIDUAL_LOCK_EXPIRY: BlockHeight = BlockHeight::from_u32(u32::MAX);

/// A pool a migration can leave a balance behind in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResidualPool {
    Orchard,
    Sapling,
}

impl ResidualPool {
    pub(crate) fn shielded_pool(self) -> ShieldedPool {
        match self {
            ResidualPool::Orchard => ShieldedPool::Orchard,
            ResidualPool::Sapling => ShieldedPool::Sapling,
        }
    }
}

impl From<ffi::MigrationSourcePool> for ResidualPool {
    fn from(pool: ffi::MigrationSourcePool) -> Self {
        match pool {
            ffi::MigrationSourcePool::Orchard => ResidualPool::Orchard,
            ffi::MigrationSourcePool::Sapling => ResidualPool::Sapling,
        }
    }
}

/// Why [`lock_residual`] locked nothing.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum LockResidualError<S> {
    /// The notes to lock could not be read.
    #[error("spendable-note selection failed: {0}")]
    Selection(#[source] S),
    /// The selected notes could not all be locked.
    #[error("locking the migration residual failed: {0}")]
    Lock(#[source] LockError<S>),
    /// A selected note's value is not a valid amount.
    #[error("a spendable note has an out-of-range value")]
    NoteValue(#[source] BalanceError),
    /// The selected notes' total is not a valid amount.
    #[error("the locked balance overflows")]
    TotalOverflow,
}

/// The [`LockOwner`] under which the account's leftover is locked: the 16 account-UUID bytes
/// followed by [`RESIDUAL_LOCK_TAG`]. A stable owner keeps re-locking idempotent across retries,
/// and cannot collide with a txid-derived owner, which occupies all 32 bytes with a transaction
/// hash.
fn residual_lock_owner(account: AccountUuid) -> LockOwner {
    let mut bytes = [0; 32];
    // Neither copy can panic: both halves are 16 bytes, as are the UUID and the tag.
    let (account_half, tag_half) = bytes.split_at_mut(RESIDUAL_LOCK_TAG.len());
    account_half.copy_from_slice(account.expose_uuid().as_bytes());
    tag_half.copy_from_slice(&RESIDUAL_LOCK_TAG);
    LockOwner::new(bytes)
}

/// Locks every unspent, not-already-locked note worth more than the marginal fee that the account
/// holds in `pool`, including notes still confirming at `chain_tip`, and returns their total value.
/// Writes nothing and returns zero when there is no such note, as when the pool holds only notes
/// worth no more than the marginal fee.
pub(crate) fn lock_residual<W>(
    wallet: &mut W,
    account: AccountUuid,
    pool: ResidualPool,
    chain_tip: BlockHeight,
) -> Result<Zatoshis, LockResidualError<<W as InputSource>::Error>>
where
    W: InputSource<AccountId = AccountUuid>
        + OutputLockStore<AccountId = AccountUuid, Error = <W as InputSource>::Error>,
{
    let pool_type = PoolType::Shielded(pool.shielded_pool());
    // Selection targets the next block, mirroring the migration adapter's own selection target.
    let received = wallet
        .select_unspent_notes(
            account,
            &[pool.shielded_pool()],
            TargetHeight::from(chain_tip + 1),
            &[],
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )
        .map_err(LockResidualError::Selection)?;
    let notes: Vec<_> = match pool {
        ResidualPool::Orchard => received
            .orchard()
            .iter()
            .map(|note| {
                let output =
                    OutputRef::new(*note.txid(), pool_type, u32::from(note.output_index()));
                (output, Zatoshis::from_u64(note.note().value().inner()))
            })
            .collect(),
        ResidualPool::Sapling => received
            .sapling()
            .iter()
            .map(|note| {
                let output =
                    OutputRef::new(*note.txid(), pool_type, u32::from(note.output_index()));
                (output, Zatoshis::from_u64(note.note().value().inner()))
            })
            .collect(),
    };

    let mut outputs = Vec::with_capacity(notes.len());
    let mut total = Zatoshis::ZERO;
    for (output, value) in notes {
        let value = value.map_err(LockResidualError::NoteValue)?;
        total = (total + value).ok_or(LockResidualError::TotalOverflow)?;
        outputs.push(output);
    }
    if !outputs.is_empty() {
        wallet
            .lock_outputs(&outputs, residual_lock_owner(account), RESIDUAL_LOCK_EXPIRY)
            .map_err(LockResidualError::Lock)?;
    }
    Ok(total)
}

/// Releases, in one database transaction, the account's locks in `pool` that [`lock_residual`]
/// placed, and returns how many it released. Locks another owner holds stay.
///
/// Fails when the wallet has no chain tip, which the lock listing needs.
pub(crate) fn unlock_residual<P, CL, R>(
    wallet: &mut WalletDb<rusqlite::Connection, P, CL, R>,
    account: AccountUuid,
    pool: ResidualPool,
) -> Result<usize, SqliteClientError>
where
    P: consensus::Parameters,
    CL: Clock,
    R: Rng,
{
    let pool_type = PoolType::Shielded(pool.shielded_pool());
    let owner = residual_lock_owner(account);
    // Listed outside the transaction, so that the transaction starts with a write: SQLite does not
    // run the busy handler when a transaction that has already read goes on to write, and a
    // concurrent writer would fail the unlock at once. An entry that is stale by the time of the
    // release is harmless, since `unlock_output` releases only a lock this owner still holds.
    let outputs: Vec<OutputRef> = wallet
        .get_locked_outputs(account)?
        .into_iter()
        .filter(|output| output.pool() == pool_type)
        .collect();
    if outputs.is_empty() {
        return Ok(0);
    }
    wallet.transactionally(|wdb| {
        let mut unlocked = 0;
        for output in &outputs {
            if wdb.unlock_output(output, owner)? {
                unlocked += 1;
            }
        }
        Ok(unlocked)
    })
}

#[cfg(test)]
mod tests;
