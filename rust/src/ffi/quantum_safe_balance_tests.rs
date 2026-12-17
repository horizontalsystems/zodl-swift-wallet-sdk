//! The wallet summary reports an account's post-quantum coins in `quantum_safe_balance`, as
//! librustzcash's `AccountBalance::pq_balance()` counts them, and not in `unshielded`, except for a
//! dust coin that librustzcash counts in `unshielded` as part of a larger group of coins.

use std::collections::HashMap;
use std::time::Instant;

use rusqlite::named_params;
use secrecy::SecretVec;
use uuid::Uuid;
use zcash_client_backend::data_api::{
    Balance as UpstreamBalance, WalletCommitmentTrees as _, WalletRead as _,
    chain::CommitmentTreeRoot, wallet,
};
use zcash_client_sqlite::{AccountUuid, WalletDb, util::SystemClock};
use zcash_primitives::{merkle_tree::HashSer as _, transaction::fees::zip317};
use zcash_protocol::{consensus::BlockHeight, value::Zatoshis};

use super::{
    AccountBalance, Balance, ConfirmationsPolicy, WalletSummary, zcashlc_free_wallet_summary,
};
use crate::{
    HoldLatch, NETWORK_ID_TESTNET, POST_FLIP_HOLD_CAP, UpstreamKind, parse_network,
    serve_wallet_summary, system_rng, test_support, zcashlc_get_wallet_summary,
    zcashlc_update_chain_tip,
};

/// A height above the fixture accounts' birthday.
pub(crate) const CHAIN_TIP: u32 = 4_200_100;
/// Where the fixture coins are mined: well below the tip, so every policy counts them.
const MINED: u32 = CHAIN_TIP - 50;
/// Where the one Sapling subtree the fixture wallets know ends, below the accounts' birthday.
const SUBTREE_END: u32 = 4_000_000;
pub(crate) const LEGACY_VALUE: Zatoshis = Zatoshis::const_from_u64(50_000);
pub(crate) const PQ_VALUE: Zatoshis = Zatoshis::const_from_u64(70_000);
/// A post-quantum coin worth no more than the ZIP 317 marginal fee at the fixture's target height
/// (5_000 on testnet below the fee reduction), which librustzcash treats as dust.
pub(crate) const DUST_PQ_VALUE: Zatoshis = Zatoshis::const_from_u64(3_000);
const SEED: [u8; 32] = [0xA5; 32];

fn policy() -> ConfirmationsPolicy {
    ConfirmationsPolicy {
        trusted: 1,
        untrusted: 2,
        allow_zero_conf_shielding: true,
    }
}

fn zat_i64(value: Zatoshis) -> i64 {
    i64::try_from(value.into_u64()).expect("a value below the maximum amount of money")
}

fn fields(balance: &Balance) -> [i64; 4] {
    [
        balance.spendable_value,
        balance.change_pending_confirmation,
        balance.value_pending_spendability,
        balance.locked_value,
    ]
}

/// What the summary reports for one account: `unshielded`, and the spendable, pending change,
/// pending spendability and locked values of `quantum_safe_balance`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Reported {
    pub(crate) unshielded: i64,
    pub(crate) quantum_safe: [i64; 4],
}

impl Reported {
    /// Neither transparent nor post-quantum value.
    pub(crate) const NOTHING: Self = Self {
        unshielded: 0,
        quantum_safe: [0; 4],
    };

    fn of(balance: &AccountBalance) -> Self {
        Self {
            unshielded: balance.unshielded,
            quantum_safe: fields(&balance.quantum_safe_balance),
        }
    }

    /// Only post-quantum value, all of it spendable: the fixture registers the coin's public key.
    pub(crate) fn spendable_pq(value: Zatoshis) -> Self {
        Self {
            unshielded: 0,
            quantum_safe: [zat_i64(value), 0, 0, 0],
        }
    }
}

/// The account's total: the sum of every field of its balance.
fn total(balance: &AccountBalance) -> i64 {
    [
        &balance.sapling_balance,
        &balance.orchard_balance,
        &balance.ironwood_balance,
        &balance.quantum_safe_balance,
    ]
    .into_iter()
    .flat_map(fields)
    .sum::<i64>()
        + balance.unshielded
}

/// Reads the per-account balances of `summary` and frees it.
pub(crate) fn reported(summary: *mut WalletSummary) -> HashMap<AccountUuid, Reported> {
    assert!(!summary.is_null(), "the summary is read");
    // SAFETY: non-null and just built by the FFI; borrowed only for this read, then freed.
    let balances = unsafe { &mut *summary }
        .account_balances_mut()
        .iter()
        .map(|balance| {
            (
                AccountUuid::from_uuid(Uuid::from_bytes(*balance.uuid_bytes())),
                Reported::of(balance),
            )
        })
        .collect();
    unsafe { zcashlc_free_wallet_summary(summary) };
    balances
}

/// A testnet wallet with an account derived from [`SEED`], whose post-quantum receivers are
/// provisioned and whose chain tip is known.
pub(crate) struct Wallet {
    _dir: tempfile::TempDir,
    path: String,
    pub(crate) account: AccountUuid,
}

impl Wallet {
    pub(crate) fn new() -> Self {
        let seed = SecretVec::new(SEED.to_vec());
        let (dir, path, account) =
            test_support::temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &seed);
        test_support::provision_pq_receivers(&path, NETWORK_ID_TESTNET, account, &SEED);
        // librustzcash has a summary only once it can estimate scan progress, which it does from a
        // completed subtree when nothing is scanned yet. A real wallet stores the subtree roots it
        // fetches from lightwalletd before it scans; this one is never verified, only stored.
        let network = parse_network(NETWORK_ID_TESTNET).expect("network");
        let mut db = WalletDb::for_path(&path, network, SystemClock, system_rng()).expect("open");
        let root = sapling::Node::read(&[0u8; 32][..]).expect("a valid Sapling node");
        db.put_sapling_subtree_roots(
            0,
            &[CommitmentTreeRoot::from_parts(
                BlockHeight::from_u32(SUBTREE_END),
                root,
            )],
        )
        .expect("the subtree root is stored");
        let tip = i32::try_from(CHAIN_TIP).expect("a height the FFI can carry");
        // SAFETY: the path is valid for its length for the duration of the call.
        let updated =
            unsafe { zcashlc_update_chain_tip(path.as_ptr(), path.len(), tip, NETWORK_ID_TESTNET) };
        assert!(updated, "chain tip update");
        Self {
            _dir: dir,
            path,
            account,
        }
    }

    /// The path of the wallet database.
    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    /// Adds a second account derived from [`SEED`], with its post-quantum receivers provisioned.
    fn add_account(&self) -> AccountUuid {
        let seed = SecretVec::new(SEED.to_vec());
        let account = test_support::add_seed_account(&self.path, NETWORK_ID_TESTNET, &seed);
        test_support::provision_pq_receivers(&self.path, NETWORK_ID_TESTNET, account, &SEED);
        account
    }

    pub(crate) fn store_legacy_utxo(&self, account: AccountUuid, value: Zatoshis) {
        self.store_legacy_utxo_mined_at(account, value, MINED);
    }

    /// Stores a legacy transparent coin mined at `height`.
    pub(crate) fn store_legacy_utxo_mined_at(
        &self,
        account: AccountUuid,
        value: Zatoshis,
        height: u32,
    ) {
        test_support::store_legacy_utxo(
            &self.path,
            NETWORK_ID_TESTNET,
            account,
            value,
            BlockHeight::from_u32(height),
        );
    }

    fn store_pq_coin(&self, account: AccountUuid, value: Zatoshis) {
        self.store_pq_coin_at(account, value, 0);
    }

    /// Stores a post-quantum coin at output `index` of the fixture transaction, beside the coins
    /// at its other outputs.
    fn store_pq_coin_at(&self, account: AccountUuid, value: Zatoshis, index: u32) {
        self.store_pq_coin_mined_at(account, value, index, MINED);
    }

    /// Stores a post-quantum coin at output `index` of the fixture transaction, mined at `height`.
    pub(crate) fn store_pq_coin_mined_at(
        &self,
        account: AccountUuid,
        value: Zatoshis,
        index: u32,
        height: u32,
    ) {
        test_support::store_pq_coin_at(
            &self.path,
            NETWORK_ID_TESTNET,
            account,
            &SEED,
            value,
            BlockHeight::from_u32(height),
            index,
        );
    }

    /// What `zcashlc_get_wallet_summary` reports for `account` under `policy`.
    pub(crate) fn reported_under(
        &self,
        account: AccountUuid,
        policy: ConfirmationsPolicy,
    ) -> Reported {
        // SAFETY: the path is valid for its length for the duration of the call.
        let summary = unsafe {
            zcashlc_get_wallet_summary(
                self.path.as_ptr(),
                self.path.len(),
                NETWORK_ID_TESTNET,
                policy,
            )
        };
        reported(summary)
            .remove(&account)
            .expect("the account is in the summary")
    }

    /// The summary `zcashlc_get_wallet_summary` returns. The caller frees it.
    fn summary_ptr(&self) -> *mut WalletSummary {
        // SAFETY: the path is valid for its length for the duration of the call.
        unsafe {
            zcashlc_get_wallet_summary(
                self.path.as_ptr(),
                self.path.len(),
                NETWORK_ID_TESTNET,
                policy(),
            )
        }
    }

    fn summary(&self) -> HashMap<AccountUuid, Reported> {
        reported(self.summary_ptr())
    }

    /// The account's unshielded total as librustzcash's own summary reports it.
    fn upstream_unshielded(&self, account: AccountUuid) -> i64 {
        let network = parse_network(NETWORK_ID_TESTNET).expect("network");
        let db = WalletDb::for_path(&self.path, network, SystemClock, system_rng()).expect("open");
        let summary = db
            .get_wallet_summary(wallet::ConfirmationsPolicy::try_from(policy()).expect("policy"))
            .expect("summary")
            .expect("the wallet has a summary");
        zat_i64(
            summary.account_balances()[&account]
                .unshielded_balance()
                .total(),
        )
    }
}

#[test]
fn pq_coin_is_reported_once_in_quantum_safe_balance_not_in_unshielded() {
    let wallet = Wallet::new();
    wallet.store_pq_coin(wallet.account, Zatoshis::const_from_u64(50_000));
    wallet.store_legacy_utxo(wallet.account, Zatoshis::const_from_u64(30_000));

    let reported = wallet.summary();

    let account = &reported[&wallet.account];
    assert_eq!(account.quantum_safe.iter().sum::<i64>(), 50_000);
    assert_eq!(account.unshielded, 30_000);
}

#[test]
fn summary_reports_pq_coins_in_quantum_safe_balance_not_unshielded() {
    let wallet = Wallet::new();
    wallet.store_legacy_utxo(wallet.account, LEGACY_VALUE);
    wallet.store_pq_coin(wallet.account, PQ_VALUE);

    let reported = wallet.summary();

    let account = &reported[&wallet.account];
    assert_eq!(
        account,
        &Reported {
            unshielded: zat_i64(LEGACY_VALUE),
            quantum_safe: [zat_i64(PQ_VALUE), 0, 0, 0],
        }
    );
    // Upstream no longer counts the post-quantum coin in its unshielded balance, so the report
    // carries that balance as is.
    assert_eq!(
        wallet.upstream_unshielded(wallet.account),
        zat_i64(LEGACY_VALUE)
    );
}

#[test]
fn summary_without_pq_coins_is_unchanged() {
    let wallet = Wallet::new();
    wallet.store_legacy_utxo(wallet.account, LEGACY_VALUE);

    let reported = wallet.summary();

    assert_eq!(
        reported[&wallet.account],
        Reported {
            unshielded: wallet.upstream_unshielded(wallet.account),
            quantum_safe: [0; 4],
        }
    );
    assert_eq!(reported[&wallet.account].unshielded, zat_i64(LEGACY_VALUE));
}

#[test]
fn pq_coins_count_only_for_their_account() {
    let wallet = Wallet::new();
    let other = wallet.add_account();
    wallet.store_pq_coin(wallet.account, PQ_VALUE);

    let reported = wallet.summary();

    assert_eq!(reported[&wallet.account], Reported::spendable_pq(PQ_VALUE));
    assert_eq!(reported[&other], Reported::NOTHING);
}

/// librustzcash leaves a post-quantum coin worth no more than the ZIP 317 marginal fee out of
/// `pq_balance` and out of `unshielded_balance`, even when it is grouped with larger coins, so the
/// dust coin is counted in neither field.
#[test]
fn a_dust_pq_coin_grouped_with_larger_ones_is_in_neither_field() {
    let network = parse_network(NETWORK_ID_TESTNET).expect("network");
    let target = BlockHeight::from_u32(CHAIN_TIP + 1);
    assert!(
        DUST_PQ_VALUE <= zip317::marginal_fee(&network, target),
        "the coin is dust at the summary's target height"
    );
    let wallet = Wallet::new();
    wallet.store_pq_coin_at(wallet.account, PQ_VALUE, 0);
    wallet.store_pq_coin_at(wallet.account, DUST_PQ_VALUE, 1);

    let reported = wallet.summary();

    assert_eq!(reported[&wallet.account], Reported::spendable_pq(PQ_VALUE));
    assert_eq!(
        wallet.upstream_unshielded(wallet.account),
        0,
        "librustzcash's unshielded balance holds legacy funds only"
    );
}

/// A wallet that does not know the chain tip yet has no summary, and the post-quantum totals read
/// beside it must not turn that into an error.
#[test]
fn summary_without_a_chain_tip_is_still_none() {
    let seed = SecretVec::new(SEED.to_vec());
    let (_dir, path, _) = test_support::temp_wallet_db_with_seed_account(NETWORK_ID_TESTNET, &seed);
    // Creating the account queues its birthday range, and the wallet reads its chain tip off that
    // queue; emptying it is how a wallet that has not learned the tip looks.
    rusqlite::Connection::open(&path)
        .expect("open")
        .execute("DELETE FROM scan_queue", [])
        .expect("clear scan queue");

    // SAFETY: the path is valid for its length for the duration of the call.
    let summary = unsafe {
        zcashlc_get_wallet_summary(path.as_ptr(), path.len(), NETWORK_ID_TESTNET, policy())
    };

    assert!(!summary.is_null(), "no chain tip is not an error");
    // SAFETY: non-null and just built by the FFI; freed below.
    let none = unsafe { &*summary };
    assert_eq!(
        none.fully_scanned_height, -1,
        "the summary is the empty one"
    );
    assert_eq!(none.account_balances_len, 0);
    unsafe { zcashlc_free_wallet_summary(summary) };
}

/// During a restore the Slipstream summary replaces the per-pool balances with the recovery view's
/// net. That view sums `v_transactions.account_balance_delta`, and `v_transactions` counts every
/// transparent output the wallet received, post-quantum coins included, so the net already holds
/// the post-quantum value: the override zeroes `quantum_safe_balance` as it zeroes `unshielded`.
#[test]
fn recovery_override_does_not_double_count_pq_coins() {
    let wallet = Wallet::new();
    wallet.store_legacy_utxo(wallet.account, LEGACY_VALUE);
    wallet.store_pq_coin(wallet.account, PQ_VALUE);
    let account = wallet.account.expose_uuid().into_bytes();

    // The views as Slipstream installs them.
    let conn = rusqlite::Connection::open(&wallet.path).expect("open");
    conn.execute_batch(slipstream_core::reconcile::RECONCILE_VIEW_SQL)
        .expect("reconcile view");
    conn.execute_batch(slipstream_core::reconcile::RECOVERY_BALANCE_VIEW_SQL)
        .expect("recovery balance view");
    let net = slipstream_core::reconcile::recovery_balances(&conn)
        .expect("recovery balances")
        .into_iter()
        .find_map(|(uuid, net)| (uuid.as_slice() == account).then_some(net))
        .expect("the account's net");
    drop(conn);
    assert_eq!(
        net,
        zat_i64(LEGACY_VALUE) + zat_i64(PQ_VALUE),
        "the recovery net includes the post-quantum coin"
    );

    let height = i32::try_from(CHAIN_TIP).expect("a height the FFI can carry");
    let (_, summary) = serve_wallet_summary(
        true,
        false,
        UpstreamKind::StaleSome,
        Some((height, height)),
        Some(true),
        HoldLatch::Idle,
        Instant::now(),
        POST_FLIP_HOLD_CAP,
        std::path::Path::new(&wallet.path),
        &std::sync::Mutex::new(None),
        || Ok(wallet.summary_ptr()),
    )
    .expect("the summary is served");

    assert!(!summary.is_null(), "the summary is served");
    // SAFETY: non-null and just built by the serve path; borrowed only for this read, then freed.
    let served = unsafe { &mut *summary }
        .account_balances_mut()
        .iter()
        .find(|balance| balance.uuid_bytes() == &account)
        .map(|balance| (Reported::of(balance), total(balance)))
        .expect("the account's balance");
    unsafe { zcashlc_free_wallet_summary(summary) };
    assert_eq!(served.0, Reported::NOTHING);
    assert_eq!(served.1, net, "the post-quantum value is counted once");

    let held = AccountBalance::recovery_only(account, net, false);
    assert_eq!(Reported::of(&held), Reported::NOTHING);
    assert_eq!(total(&held), net);
}

/// The `key_scope` of a post-quantum receiver's row in librustzcash's `addresses` table.
const PQ_EXTERNAL_KEY_SCOPE: i64 = -2;
/// A post-quantum coin that is mined but not yet spendable.
const PENDING_VALUE: Zatoshis = Zatoshis::const_from_u64(81_000);
/// A post-quantum coin that a lock holds.
const LOCKED_VALUE: Zatoshis = Zatoshis::const_from_u64(92_000);

/// Where a coin is mined to have `confirmations` confirmations at the chain tip.
fn mined_with(confirmations: u32) -> u32 {
    CHAIN_TIP + 1 - confirmations
}

/// Moves the coin of `value` to a transaction of its own, mined at `height`.
///
/// The fixture stores every coin in one transaction, so the coins share a mined height.
fn mine_coin_at(path: &str, value: Zatoshis, height: u32) {
    let conn = rusqlite::Connection::open(path).unwrap();
    let params = named_params![":height": height, ":value": value.into_u64()];
    conn.execute(
        "INSERT INTO transactions (
             txid, created, mined_height, tx_index, expiry_height, raw, fee, target_height,
             min_observed_height, trust_status, zip318_kind)
         SELECT randomblob(32), created, :height, tx_index, expiry_height, raw, fee,
             target_height, min(min_observed_height, :height), trust_status, zip318_kind
         FROM transactions
         WHERE id_tx = (
             SELECT transaction_id FROM transparent_received_outputs WHERE value_zat = :value)",
        params,
    )
    .unwrap();
    let moved = conn
        .execute(
            "UPDATE transparent_received_outputs SET transaction_id = last_insert_rowid()
             WHERE value_zat = :value",
            named_params![":value": value.into_u64()],
        )
        .unwrap();
    assert_eq!(moved, 1, "exactly the one coin moved");
}

/// Asserts that the Quantum Safe balance the FFI reports for `wallet`'s account under the default policy is
/// the account's `AccountBalance::pq_balance()` from librustzcash: its spendable, pending change,
/// pending spendability and locked values. Returns that balance.
fn assert_reported_matches_upstream(wallet: &Wallet) -> UpstreamBalance {
    let network = parse_network(NETWORK_ID_TESTNET).unwrap();
    let db = WalletDb::for_path(wallet.path(), network, SystemClock, system_rng()).unwrap();
    let upstream = db
        .get_wallet_summary(wallet::ConfirmationsPolicy::default())
        .unwrap()
        .unwrap();
    let expected = *upstream.account_balances()[&wallet.account].pq_balance();
    let reported = wallet.reported_under(wallet.account, ConfirmationsPolicy::default());
    assert_eq!(
        reported.quantum_safe,
        [
            zat_i64(expected.spendable_value()),
            zat_i64(expected.change_pending_confirmation()),
            zat_i64(expected.value_pending_spendability()),
            zat_i64(expected.locked_value()),
        ]
    );
    expected
}

#[test]
fn the_reported_quantum_safe_balance_is_librustzcashs_pq_balance() {
    let a = Wallet::new();
    a.store_pq_coin_mined_at(a.account, PQ_VALUE, 0, mined_with(10));
    a.store_pq_coin_mined_at(a.account, PENDING_VALUE, 1, mined_with(10));
    a.store_pq_coin_mined_at(a.account, DUST_PQ_VALUE, 2, mined_with(10));
    a.store_pq_coin_mined_at(a.account, LOCKED_VALUE, 3, mined_with(10));
    mine_coin_at(a.path(), PENDING_VALUE, mined_with(1));
    let locked = rusqlite::Connection::open(a.path())
        .unwrap()
        .execute(
            "UPDATE transparent_received_outputs SET lock_expiry_height = :height
             WHERE value_zat = :value",
            named_params![":height": CHAIN_TIP + 1000, ":value": LOCKED_VALUE.into_u64()],
        )
        .unwrap();
    assert_eq!(locked, 1, "exactly the locked coin is locked");

    let balance = assert_reported_matches_upstream(&a);
    assert_eq!(balance.spendable_value(), PQ_VALUE);
    assert_eq!(balance.value_pending_spendability(), PENDING_VALUE);
    assert_eq!(balance.locked_value(), LOCKED_VALUE);

    // A coin whose receiver's public key the wallet does not hold waits for that key, not for
    // confirmations.
    let b = Wallet::new();
    b.store_pq_coin_mined_at(b.account, PQ_VALUE, 0, mined_with(10));
    rusqlite::Connection::open(b.path())
        .unwrap()
        .execute(
            "UPDATE addresses SET pq_public_key = NULL, pq_key_mode = NULL
             WHERE key_scope = :key_scope",
            named_params![":key_scope": PQ_EXTERNAL_KEY_SCOPE],
        )
        .unwrap();

    let balance = assert_reported_matches_upstream(&b);
    assert_eq!(balance.spendable_value(), Zatoshis::ZERO);
    assert_eq!(balance.value_pending_spendability(), PQ_VALUE);
}

#[test]
fn a_quantum_safe_coin_is_pending_until_its_tenth_confirmation_despite_zero_conf_shielding() {
    let default = ConfirmationsPolicy::default();
    assert!(
        default.allow_zero_conf_shielding,
        "the policy allows zero-confirmation shielding"
    );
    let young = Wallet::new();
    young.store_pq_coin_mined_at(young.account, PQ_VALUE, 0, mined_with(1));
    let nine = Wallet::new();
    nine.store_pq_coin_mined_at(nine.account, PQ_VALUE, 0, mined_with(9));
    let ripe = Wallet::new();
    ripe.store_pq_coin_mined_at(ripe.account, PQ_VALUE, 0, mined_with(10));

    let young = young.reported_under(young.account, default);
    let nine = nine.reported_under(nine.account, ConfirmationsPolicy::default());
    let ripe = ripe.reported_under(ripe.account, ConfirmationsPolicy::default());

    assert_eq!(young.quantum_safe, [0, 0, zat_i64(PQ_VALUE), 0]);
    assert_eq!(nine.quantum_safe, [0, 0, zat_i64(PQ_VALUE), 0]);
    assert_eq!(ripe, Reported::spendable_pq(PQ_VALUE));
}

/// Records that the transaction of the post-quantum coin worth `pq_value` spends the legacy coin
/// worth `spent_value`, which belongs to the same account: the wallet paid itself, as a Quantum
/// Safe move does.
fn spend_legacy_coin_in_pq_coin_transaction(path: &str, spent_value: Zatoshis, pq_value: Zatoshis) {
    let conn = rusqlite::Connection::open(path).unwrap();
    let recorded = conn
        .execute(
            "INSERT INTO transparent_received_output_spends (
                 transparent_received_output_id, transaction_id)
             SELECT spent.id, paid.transaction_id
             FROM transparent_received_outputs spent, transparent_received_outputs paid
             WHERE spent.value_zat = :spent AND paid.value_zat = :paid",
            named_params![":spent": spent_value.into_u64(), ":paid": pq_value.into_u64()],
        )
        .unwrap();
    assert_eq!(recorded, 1, "exactly the one spend is recorded");
}

/// A coin that the wallet paid itself is change: it is spendable from the trusted confirmations
/// (3 by default) and is pending change, not pending spendability, before that.
#[test]
fn a_self_paid_pq_coin_is_pending_change_until_its_trusted_confirmations() {
    let reported_with = |confirmations: u32| {
        let wallet = Wallet::new();
        wallet.store_legacy_utxo_mined_at(wallet.account, LEGACY_VALUE, mined_with(20));
        wallet.store_pq_coin_mined_at(wallet.account, PQ_VALUE, 0, mined_with(confirmations));
        spend_legacy_coin_in_pq_coin_transaction(wallet.path(), LEGACY_VALUE, PQ_VALUE);
        wallet
            .reported_under(wallet.account, ConfirmationsPolicy::default())
            .quantum_safe
    };

    assert_eq!(reported_with(1), [0, zat_i64(PQ_VALUE), 0, 0]);
    assert_eq!(reported_with(2), [0, zat_i64(PQ_VALUE), 0, 0]);
    assert_eq!(reported_with(3), [zat_i64(PQ_VALUE), 0, 0, 0]);
}

#[test]
fn other_balances_keep_the_callers_policy() {
    let wallet = Wallet::new();
    wallet.store_legacy_utxo_mined_at(wallet.account, LEGACY_VALUE, mined_with(1));

    let reported = wallet.reported_under(wallet.account, ConfirmationsPolicy::default());

    assert_eq!(
        reported,
        Reported {
            unshielded: zat_i64(LEGACY_VALUE),
            quantum_safe: [0; 4],
        },
        "zero-conf shielding still counts the one-confirmation legacy coin"
    );
}
