//! The wallet summary with the Quantum Safe balance read the way a payment selects coins.
//!
//! librustzcash counts a post-quantum transparent coin in `pq_balance` as spendable from zero
//! confirmations when the policy allows zero-confirmation shielding, yet a payment selects a
//! transparent coin only once it has the policy's untrusted confirmations. Reading the Quantum
//! Safe balance under the policy the caller gave would therefore report a coin as spendable
//! before a payment can spend it. The reader here reads the summary a second time under
//! [`payment_policy`], which turns the allowance off, and takes only the post-quantum balances
//! from that read. Everything else keeps the caller's policy.

use std::{collections::HashMap, fmt, hash::Hash};

use zcash_client_backend::data_api::{
    Balance, WalletRead, WalletSummary,
    wallet::{ConfirmationsPolicy, ConfirmationsPolicyError},
};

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

/// The summary read under the payment policy has no balance for an account of the first read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PqBalanceMissing;

impl fmt::Display for PqBalanceMissing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the payment-policy summary has no balance for an account of the summary"
        )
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
    /// The two reads disagree about which accounts exist.
    AccountMissing(PqBalanceMissing),
}

impl<DbE: fmt::Display> fmt::Display for SummaryReadError<DbE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(e) => write!(f, "{e}"),
            Self::Policy(e) => write!(f, "could not build the payment policy: {e}"),
            Self::AccountMissing(e) => write!(f, "{e}"),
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

/// Reads the wallet summary under `policy`, and each account's `pq_balance` from a second read
/// under [`payment_policy`].
///
/// A wallet with no summary yet has none under either read.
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
    // Both reads see the same wallet, but a write between them can add an account to the second,
    // which this ignores, or leave one out of it, which is an error.
    let Some(payable) = db
        .get_wallet_summary(payment)
        .map_err(SummaryReadError::Read)?
    else {
        return Err(SummaryReadError::AccountMissing(PqBalanceMissing));
    };
    let mut pq_balances = HashMap::new();
    for account in summary.account_balances().keys() {
        let balance = payable
            .account_balances()
            .get(account)
            .ok_or(SummaryReadError::AccountMissing(PqBalanceMissing))?;
        pq_balances.insert(*account, *balance.pq_balance());
    }
    Ok(Some(SummaryWithPq {
        summary,
        pq_balances,
    }))
}

#[cfg(test)]
mod tests;
