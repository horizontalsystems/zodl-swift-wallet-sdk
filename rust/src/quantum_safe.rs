//! The conditions for Move to Quantum Safe to be available for an account.
//!
//! The move is available for an account only when all three hold: the account is derived from the
//! wallet's seed, the network upgrade that introduces post-quantum transparent addresses (NU8)
//! is active, and the network is not mainnet. This module computes them from the wallet database
//! and the network parameters; it neither derives the account's post-quantum address nor builds
//! the move.

use zcash_client_backend::data_api::{Account, AccountSource, WalletRead};
use zcash_protocol::consensus::{NetworkType, NetworkUpgrade, Parameters};

#[cfg(test)]
mod tests;

/// The three conditions for Move to Quantum Safe to be available for an account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct QuantumSafeConditions {
    /// The account is derived from the wallet's seed, not imported from a viewing key.
    pub is_seed_account: bool,
    /// NU8 is active at the next block, the one after the wallet's chain tip. A wallet that has
    /// not scanned has no chain tip, so it is not active.
    pub is_upgrade_active: bool,
    /// The network is not mainnet.
    pub is_network_supported: bool,
}

/// Computes the [`QuantumSafeConditions`] of `account`, judging NU8 at the chain tip plus one, as
/// the pool migration's gate does.
///
/// Fails when the wallet has no such account, or when the wallet cannot be read.
pub(crate) fn quantum_safe_conditions<DbT, P>(
    db: &DbT,
    params: &P,
    account: DbT::AccountId,
) -> anyhow::Result<QuantumSafeConditions>
where
    DbT: WalletRead,
    DbT::Error: std::fmt::Display,
    P: Parameters,
{
    let account = db
        .get_account(account)
        .map_err(|e| anyhow::anyhow!("Error while fetching the account: {}", e))?
        .ok_or_else(|| anyhow::anyhow!("The wallet has no such account."))?;
    let is_seed_account = matches!(account.source(), AccountSource::Derived { .. });

    let next_height = db
        .chain_height()
        .map_err(|e| anyhow::anyhow!("Error while fetching chain height: {}", e))?
        .map(|tip| tip + 1);
    let is_upgrade_active = match (next_height, params.activation_height(NetworkUpgrade::Nu8)) {
        (Some(next), Some(activation)) => next >= activation,
        _ => false,
    };

    Ok(QuantumSafeConditions {
        is_seed_account,
        is_upgrade_active,
        is_network_supported: params.network_type() != NetworkType::Main,
    })
}
