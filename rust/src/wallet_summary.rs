//! The wallet summary with the Quantum Safe balance read the way a payment selects coins.
//!
//! librustzcash counts a post-quantum transparent coin in `pq_balance` as spendable from zero
//! confirmations when the policy allows zero-confirmation shielding, yet a payment selects a
//! transparent coin only once it has the policy's untrusted confirmations. Reading the Quantum
//! Safe balance under the policy the caller gave would therefore report a coin as spendable
//! before a payment can spend it. The reader here reads the summary once under the caller's
//! policy, then reads each account's transparent receiver balances under [`payment_policy`],
//! which turns the allowance off, and takes the Quantum Safe balance from the post-quantum
//! entries of those. Everything else keeps the caller's policy.

use std::{collections::HashMap, fmt, hash::Hash};

use zcash_client_backend::{
    address::TransparentReceiver,
    data_api::{
        Balance, WalletRead, WalletSummary,
        wallet::{ConfirmationsPolicy, ConfirmationsPolicyError, TargetHeight},
    },
};
use zcash_protocol::value::BalanceError;

/// A wallet summary together with each account's post-quantum balance as a payment can spend it.
#[derive(Clone, Debug)]
pub(crate) struct SummaryWithPq<AccountId: Eq + Hash> {
    summary: WalletSummary<AccountId>,
    pq_balances: HashMap<AccountId, Balance>,
}

impl<AccountId: Copy + Eq + Hash> SummaryWithPq<AccountId> {
    /// The summary under the policy the caller gave.
    pub(crate) fn summary(&self) -> &WalletSummary<AccountId> {
        &self.summary
    }

    /// The post-quantum balance of `account` under the payment policy.
    pub(crate) fn pq_balance(&self, account: &AccountId) -> Result<&Balance, PqBalanceMissing> {
        self.pq_balances.get(account).ok_or(PqBalanceMissing)
    }
}

/// No post-quantum balance was read for the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PqBalanceMissing;

impl fmt::Display for PqBalanceMissing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no post-quantum balance was read for the account")
    }
}

impl std::error::Error for PqBalanceMissing {}

/// Why the summary could not be read.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum SummaryReadError<DbE> {
    /// The wallet database could not produce a summary.
    Read(DbE),
    /// The payment policy could not be built from the caller's policy.
    Policy(ConfirmationsPolicyError),
    /// An account's post-quantum receiver balances add up to more than a balance can hold.
    PqBalanceOverflow(BalanceError),
}

impl<DbE: fmt::Display> fmt::Display for SummaryReadError<DbE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(e) => write!(f, "{e}"),
            Self::Policy(e) => write!(f, "could not build the payment policy: {e}"),
            Self::PqBalanceOverflow(e) => {
                write!(f, "the post-quantum receiver balances overflow: {e}")
            }
        }
    }
}

impl<DbE: fmt::Debug + fmt::Display> std::error::Error for SummaryReadError<DbE> {}

/// The policy a payment selects coins under: `policy`'s trusted and untrusted confirmations, with
/// zero-confirmation shielding off, so that a transparent coin needs the untrusted confirmations.
pub(crate) fn payment_policy(
    policy: ConfirmationsPolicy,
) -> Result<ConfirmationsPolicy, ConfirmationsPolicyError> {
    ConfirmationsPolicy::new(policy.trusted(), policy.untrusted(), false)
}

/// Reads the wallet summary under `policy`, and each account's `pq_balance` as the sum of its
/// post-quantum receiver balances under [`payment_policy`].
///
/// A wallet with no summary yet has no balances to read.
pub(crate) fn read_wallet_summary<DB>(
    db: &DB,
    policy: ConfirmationsPolicy,
) -> Result<Option<SummaryWithPq<DB::AccountId>>, SummaryReadError<DB::Error>>
where
    DB: WalletRead,
    DB::AccountId: Eq + Hash,
{
    let payment = payment_policy(policy).map_err(SummaryReadError::Policy)?;
    let Some(summary) = db
        .get_wallet_summary(policy)
        .map_err(SummaryReadError::Read)?
    else {
        return Ok(None);
    };
    // The summary counts from the block after the chain tip.
    let target = TargetHeight::from(summary.chain_tip_height() + 1);
    let mut pq_balances = HashMap::new();
    for account in summary.account_balances().keys() {
        let receivers = db
            .get_transparent_balances(*account, target, payment)
            .map_err(SummaryReadError::Read)?;
        let mut total = Balance::ZERO;
        for (receiver, (_, balance)) in &receivers {
            if matches!(receiver, TransparentReceiver::PqP2sh(_)) {
                total = (total + *balance).map_err(SummaryReadError::PqBalanceOverflow)?;
            }
        }
        pq_balances.insert(*account, total);
    }
    Ok(Some(SummaryWithPq {
        summary,
        pq_balances,
    }))
}

#[cfg(test)]
mod tests;
