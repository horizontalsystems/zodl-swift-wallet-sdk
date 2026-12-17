//! The conditions for Move to Quantum Safe to be available for an account.
//!
//! The move is available for an account only when both hold: the account is derived from the
//! wallet's seed, and the network upgrade that introduces post-quantum transparent addresses (NU8)
//! is active. This module computes them from the wallet database and the network parameters.
//! librustzcash sets up an account's post-quantum receivers from its seed, and registers their
//! keys, whenever it opens the wallet with the seed and when it creates the account;
//! [`provision_pq_receivers`] asks it to do so for a wallet opened without the seed.
//! [`quantum_safe_address`] returns the account's post-quantum address, which the wallet issues
//! from those receivers. Neither builds the move. [`spending_keys`] adds the signer of an account's
//! post-quantum coins to its spending key, so that a transaction can spend them. The value of an
//! account's post-quantum coins comes from librustzcash's wallet summary, not from this module.

use std::fmt;

use zcash_client_backend::data_api::{Account, AccountSource, WalletRead};
use zcash_protocol::consensus::{NetworkUpgrade, Parameters};

mod address;
mod receivers;
mod signer;
mod transfer;

pub(crate) use address::{QuantumSafeAddressError, quantum_safe_address};
pub(crate) use receivers::{ProvisionReceiversError, provision_pq_receivers};
pub(crate) use signer::spending_keys;
pub(crate) use transfer::{move_sources, propose_move, quote_move};

#[cfg(test)]
mod spending_tests;
#[cfg(test)]
mod tests;

/// Where an account's keys come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccountOrigin {
    /// Derived from the wallet's seed.
    Seed,
    /// Imported from a viewing key: a Ledger, Keystone or view-only account.
    Imported,
}

/// Whether NU8 is active at the block after the wallet's chain tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpgradeStatus {
    /// NU8 is active at the next block.
    Active,
    /// NU8 is not active at the next block, or the wallet has not scanned and so has no chain tip.
    NotActive,
}

/// The two conditions for Move to Quantum Safe to be available for an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct QuantumSafeConditions {
    account_origin: AccountOrigin,
    upgrade: UpgradeStatus,
}

impl QuantumSafeConditions {
    /// Whether the account is derived from the wallet's seed or imported from a viewing key.
    pub(crate) fn account_origin(&self) -> AccountOrigin {
        self.account_origin
    }

    /// Whether NU8 is active at the next block, the one after the wallet's chain tip.
    pub(crate) fn upgrade(&self) -> UpgradeStatus {
        self.upgrade
    }
}

/// Why [`quantum_safe_conditions`] could not compute the conditions.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum QuantumSafeConditionsError<DbE> {
    /// Reading the account from the wallet failed.
    AccountRead(DbE),
    /// The wallet has no such account.
    UnknownAccount,
    /// Reading the wallet's chain height failed.
    ChainHeightRead(DbE),
}

impl<DbE: fmt::Display> fmt::Display for QuantumSafeConditionsError<DbE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QuantumSafeConditionsError::AccountRead(e) => {
                write!(f, "Error while fetching the account: {e}")
            }
            QuantumSafeConditionsError::UnknownAccount => {
                write!(f, "The wallet has no such account.")
            }
            QuantumSafeConditionsError::ChainHeightRead(e) => {
                write!(f, "Error while fetching chain height: {e}")
            }
        }
    }
}

impl<DbE: fmt::Debug + fmt::Display> std::error::Error for QuantumSafeConditionsError<DbE> {}

/// Computes the [`QuantumSafeConditions`] of `account`, judging NU8 at the chain tip plus one, as
/// the pool migration's gate does. The network is no condition of its own: on mainnet the move is
/// available once NU8 activates there.
///
/// Fails when the wallet has no such account, or when the wallet cannot be read.
pub(crate) fn quantum_safe_conditions<DbT, P>(
    db: &DbT,
    params: &P,
    account: DbT::AccountId,
) -> Result<QuantumSafeConditions, QuantumSafeConditionsError<DbT::Error>>
where
    DbT: WalletRead,
    P: Parameters,
{
    let account = db
        .get_account(account)
        .map_err(QuantumSafeConditionsError::AccountRead)?
        .ok_or(QuantumSafeConditionsError::UnknownAccount)?;
    let account_origin = match account.source() {
        AccountSource::Derived { .. } => AccountOrigin::Seed,
        AccountSource::Imported { .. } => AccountOrigin::Imported,
    };

    let next_height = db
        .chain_height()
        .map_err(QuantumSafeConditionsError::ChainHeightRead)?
        .map(|tip| tip + 1);
    let upgrade = match (next_height, params.activation_height(NetworkUpgrade::Nu8)) {
        (Some(next), Some(activation)) if next >= activation => UpgradeStatus::Active,
        _ => UpgradeStatus::NotActive,
    };

    Ok(QuantumSafeConditions {
        account_origin,
        upgrade,
    })
}
