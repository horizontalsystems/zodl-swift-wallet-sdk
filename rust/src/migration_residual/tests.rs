//! Tests for [`super::lock_residual`] and [`super::unlock_residual`].
//!
//! The wallet holds notes in both pools a leftover can stay in, so every test can show that the
//! pool it does not name is left alone.

use zcash_client_backend::{
    data_api::{
        Account as _, WalletRead as _,
        testing::{AddressType, FakeCompactOutput},
        wallet::{
            ConfirmationsPolicy, TargetHeight,
            input_selection::{LockFilter, LockedInputPolicy},
        },
    },
    wallet::{LockOwner, OutputRef},
};
use zcash_client_sqlite::AccountUuid;
use zcash_protocol::{PoolType, ShieldedPool, consensus::BlockHeight, value::Zatoshis};

use super::*;
use crate::send_max::tests::{
    TestWallet, migration_lanes::ironwood_wallet_with_sapling_and_orchard_notes,
};

const SAPLING_NOTES: [u64; 2] = [300_000, 200_000];
const ORCHARD_NOTES: [u64; 1] = [400_000];

fn two_pool_wallet() -> TestWallet {
    ironwood_wallet_with_sapling_and_orchard_notes(&SAPLING_NOTES, &ORCHARD_NOTES)
}

fn account(st: &TestWallet) -> AccountUuid {
    st.test_account().unwrap().id()
}

fn tip(st: &TestWallet) -> BlockHeight {
    st.wallet().chain_height().unwrap().unwrap()
}

fn lock(st: &mut TestWallet, pool: ResidualPool) -> Zatoshis {
    let account = account(st);
    let tip = tip(st);
    lock_residual(st.wallet_mut(), account, pool, tip).unwrap()
}

fn unlock(st: &mut TestWallet, pool: ResidualPool) -> usize {
    let account = account(st);
    unlock_residual(st.wallet_mut().db_mut(), account, pool).unwrap()
}

fn locked(st: &TestWallet) -> Vec<OutputRef> {
    st.wallet().get_locked_outputs(account(st)).unwrap()
}

fn locked_pools(st: &TestWallet) -> Vec<PoolType> {
    locked(st).iter().map(OutputRef::pool).collect()
}

#[test]
fn locking_sapling_locks_every_sapling_note_and_no_orchard_note() {
    let mut st = two_pool_wallet();

    assert_eq!(
        lock(&mut st, ResidualPool::Sapling),
        Zatoshis::const_from_u64(500_000)
    );
    assert_eq!(locked_pools(&st), vec![PoolType::SAPLING; 2]);
}

#[test]
fn locking_orchard_locks_every_orchard_note_and_no_sapling_note() {
    let mut st = two_pool_wallet();

    assert_eq!(
        lock(&mut st, ResidualPool::Orchard),
        Zatoshis::const_from_u64(400_000)
    );
    assert_eq!(locked_pools(&st), vec![PoolType::ORCHARD]);
}

#[test]
fn unlocking_one_pool_keeps_the_other_pools_lock() {
    let mut st = two_pool_wallet();
    lock(&mut st, ResidualPool::Sapling);
    lock(&mut st, ResidualPool::Orchard);

    assert_eq!(unlock(&mut st, ResidualPool::Sapling), 2);
    assert_eq!(locked_pools(&st), vec![PoolType::ORCHARD]);
    assert_eq!(unlock(&mut st, ResidualPool::Orchard), 1);
    assert_eq!(locked(&st), Vec::new());
}

#[test]
fn unlocking_keeps_a_lock_another_owner_holds() {
    let mut st = two_pool_wallet();
    let target = TargetHeight::from(tip(&st) + 1);
    let notes = st
        .wallet()
        .select_unspent_notes(
            account(&st),
            &[ShieldedPool::Sapling],
            target,
            &[],
            LockFilter::Policy(&LockedInputPolicy::Exclude),
        )
        .unwrap();
    let note = &notes.sapling()[0];
    let other = OutputRef::new(
        *note.txid(),
        PoolType::SAPLING,
        u32::from(note.output_index()),
    );
    let other_value = note.note().value().inner();
    st.wallet_mut()
        .lock_outputs(
            &[other],
            LockOwner::new([1; 32]),
            BlockHeight::from_u32(u32::MAX),
        )
        .unwrap();

    assert_eq!(
        lock(&mut st, ResidualPool::Sapling),
        Zatoshis::const_from_u64(500_000 - other_value)
    );
    assert_eq!(unlock(&mut st, ResidualPool::Sapling), 1);
    assert_eq!(locked(&st), vec![other]);
}

#[test]
fn repeating_the_lock_locks_nothing_more() {
    let mut st = two_pool_wallet();
    lock(&mut st, ResidualPool::Sapling);

    assert_eq!(lock(&mut st, ResidualPool::Sapling), Zatoshis::ZERO);
    assert_eq!(unlock(&mut st, ResidualPool::Sapling), 2);
}

#[test]
fn a_note_still_confirming_is_locked() {
    let mut st = two_pool_wallet();
    let output = FakeCompactOutput::new(
        st.test_account_sapling().unwrap().clone(),
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(100_000),
    );
    let height = st.generate_next_block_multi(&[output]).0;
    st.scan_cached_blocks(height, 1);
    let summary = st
        .get_wallet_summary(ConfirmationsPolicy::default())
        .unwrap();
    assert_eq!(
        summary.account_balances()[&account(&st)]
            .sapling_balance()
            .spendable_value(),
        Zatoshis::const_from_u64(500_000),
        "the new note is not spendable yet"
    );

    assert_eq!(
        lock(&mut st, ResidualPool::Sapling),
        Zatoshis::const_from_u64(600_000)
    );
    assert_eq!(locked_pools(&st), vec![PoolType::SAPLING; 3]);
}

#[test]
fn nothing_to_lock_returns_zero() {
    let mut st = ironwood_wallet_with_sapling_and_orchard_notes(&[], &ORCHARD_NOTES);

    assert_eq!(lock(&mut st, ResidualPool::Sapling), Zatoshis::ZERO);
    assert_eq!(unlock(&mut st, ResidualPool::Sapling), 0);
}

/// Users hold locks placed under these owner bytes, so a change to them would strand the locks.
#[test]
fn a_lock_under_the_shipped_owner_bytes_is_released() {
    let mut st = two_pool_wallet();
    let account = account(&st);
    let mut shipped = [0; 32];
    shipped[..16].copy_from_slice(account.expose_uuid().as_bytes());
    shipped[16..].copy_from_slice(b"zodl.residual.lk");
    lock(&mut st, ResidualPool::Orchard);
    let output = locked(&st)[0];

    assert!(
        st.wallet_mut()
            .unlock_output(&output, LockOwner::new(shipped))
            .unwrap()
    );
}
