//! The value of each account's post-quantum transparent coins, which the wallet summary reports
//! apart from the account's legacy transparent balance.
//!
//! librustzcash counts post-quantum coins in an account's unshielded balance and does not report
//! them separately. This module reads them per receiver from the wallet's transparent balances,
//! where a post-quantum receiver is told apart from a legacy one, so that the summary can move
//! their value out of the unshielded balance.

use std::collections::BTreeMap;
use std::convert::Infallible;

use zcash_client_backend::data_api::{
    TransparentBalances, WalletRead,
    wallet::{ConfirmationsPolicy, TargetHeight},
};
use zcash_client_sqlite::AccountUuid;
use zcash_protocol::value::Zatoshis;

/// Why the post-quantum value of an account could not be computed or split off its unshielded
/// balance.
///
/// `DbE` is the wallet's error type, for the cases that read the wallet. The pure computations
/// ([`pq_total`] and [`without_pq`]) never construct those cases, so a caller that has no wallet
/// error to carry picks [`Infallible`], and [`pq_totals`] picks the wallet's own error type to
/// pass their errors on.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum PqBalanceError<DbE = Infallible> {
    /// The post-quantum coins together exceed the maximum amount of money.
    #[error("The total value of the post-quantum coins overflows.")]
    Overflow,
    /// The post-quantum value is greater than the unshielded balance that should include it.
    #[error("The post-quantum value exceeds the unshielded balance that includes it.")]
    ExceedsUnshielded,
    /// Reading the wallet's chain tip failed.
    #[error("Error while fetching chain height: {0}")]
    ChainHeightRead(#[source] DbE),
    /// Reading the wallet's accounts failed.
    #[error("Error while fetching the accounts: {0}")]
    AccountsRead(#[source] DbE),
    /// Reading an account's transparent balances failed.
    #[error("Error while fetching the transparent balances: {0}")]
    BalancesRead(#[source] DbE),
}

/// The total value of the post-quantum receivers' balances in `balances`. Legacy receivers are
/// left out.
pub(crate) fn pq_total<DbE>(
    balances: &TransparentBalances,
) -> Result<Zatoshis, PqBalanceError<DbE>> {
    balances
        .iter()
        .filter(|(receiver, _)| !receiver.is_legacy())
        .try_fold(Zatoshis::ZERO, |total, (_, (_, balance))| {
            (total + balance.total()).ok_or(PqBalanceError::Overflow)
        })
}

/// What is left of `unshielded` once `pq`, the post-quantum value it includes, is taken out.
///
/// Fails when `pq` is greater than `unshielded`, which cannot then include it.
pub(crate) fn without_pq<DbE>(
    unshielded: Zatoshis,
    pq: Zatoshis,
) -> Result<Zatoshis, PqBalanceError<DbE>> {
    (unshielded - pq).ok_or(PqBalanceError::ExceedsUnshielded)
}

/// The post-quantum value of each of `accounts`, from their transparent balances at `target`
/// under `policy`.
pub(crate) fn pq_totals<DbT>(
    db: &DbT,
    accounts: impl IntoIterator<Item = AccountUuid>,
    target: TargetHeight,
    policy: ConfirmationsPolicy,
) -> Result<BTreeMap<AccountUuid, Zatoshis>, PqBalanceError<DbT::Error>>
where
    DbT: WalletRead<AccountId = AccountUuid>,
{
    let mut totals = BTreeMap::new();
    for account in accounts {
        let balances = db
            .get_transparent_balances(account, target, policy)
            .map_err(PqBalanceError::BalancesRead)?;
        totals.insert(account, pq_total(&balances)?);
    }
    Ok(totals)
}

/// The post-quantum value of every account in `db` under `policy`, at the target height the
/// wallet summary uses: the block after the chain tip.
///
/// A wallet that does not know the chain tip has no summary either, so it gets no totals rather
/// than an error.
pub(crate) fn pq_totals_at_tip<DbT>(
    db: &DbT,
    policy: ConfirmationsPolicy,
) -> Result<BTreeMap<AccountUuid, Zatoshis>, PqBalanceError<DbT::Error>>
where
    DbT: WalletRead<AccountId = AccountUuid>,
{
    let Some(tip) = db.chain_height().map_err(PqBalanceError::ChainHeightRead)? else {
        return Ok(BTreeMap::new());
    };
    let accounts = db.get_account_ids().map_err(PqBalanceError::AccountsRead)?;
    // `BlockHeight + u32` saturates at `BlockHeight::MAX`, so the target cannot overflow.
    pq_totals(db, accounts, TargetHeight::from(tip + 1), policy)
}

#[cfg(test)]
mod tests;
