//! Wallet fixtures shared by the crate's unit tests.
//!
//! They hold only wallet state, so tests outside voting use them too; the
//! voting fixtures build on them.

use std::convert::Infallible;

use prost::Message as _;
use zcash_client_backend::data_api::{
    Account as _, AccountBirthday, AccountPurpose, WalletRead as _, WalletWrite,
    chain::{BlockSource, error::Error as ChainError, scan_cached_blocks},
};
use zcash_client_backend::proto::compact_formats::{ChainMetadata, CompactBlock};
use zcash_client_sqlite::WalletDb;
use zcash_client_sqlite::util::SystemClock;
use zcash_client_sqlite::wallet::init::WalletMigrator;

/// An initialized, empty wallet database in a fresh temporary directory.
///
/// Returns the directory guard alongside the database path: the guard removes the
/// directory when it drops, so a caller must hold it for as long as it uses the path.
///
/// The schema is the one a real wallet gets: the same migrator, the SDK's external
/// migrations included, that [`zcashlc_init_data_database`](crate::zcashlc_init_data_database)
/// runs. No seed is supplied, which is enough for a wallet with no derived accounts.
pub(crate) fn temp_wallet_db(network_id: u32) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("wallet.db").to_string_lossy().into_owned();
    let network = crate::parse_network(network_id).expect("network");
    let mut db =
        WalletDb::for_path(&path, network, SystemClock, crate::system_rng()).expect("open");
    WalletMigrator::new()
        .with_external_migrations(crate::ext_schema::external_migrations())
        .init_or_migrate(&mut db)
        .expect("init");
    (dir, path)
}

/// Provisions the post-quantum receivers of `account`, which `seed` derived, in the wallet database
/// at `path`, through the code `zcashlc_provision_pq_receivers` runs.
pub(crate) fn provision_pq_receivers(
    path: &str,
    network_id: u32,
    account: zcash_client_sqlite::AccountUuid,
    seed: &[u8],
) {
    let account_uuid = account.expose_uuid().into_bytes();
    // SAFETY: each pointer is valid for its length for the duration of the call.
    let provisioned = unsafe {
        crate::zcashlc_provision_pq_receivers(
            path.as_ptr(),
            path.len(),
            network_id,
            account_uuid.as_ptr(),
            seed.as_ptr(),
            seed.len(),
        )
    };
    assert!(provisioned, "the account's receivers are provisioned");
}

/// Stores one coin of `value`, mined at `height`, paying the first external post-quantum receiver
/// of `account` in the wallet database at `path`, the way the wallet stores a real post-quantum
/// coin.
///
/// The wallet's listing of transparent receivers never returns post-quantum receivers, so the
/// receiver is derived from `seed`, which derived the account, and the account's receivers must
/// already be provisioned, see [`provision_pq_receivers`].
pub(crate) fn store_pq_coin(
    path: &str,
    network_id: u32,
    account: zcash_client_sqlite::AccountUuid,
    seed: &[u8],
    value: zcash_protocol::value::Zatoshis,
    height: zcash_protocol::consensus::BlockHeight,
) {
    store_pq_coin_at(path, network_id, account, seed, value, height, 0);
}

/// [`store_pq_coin`], with the coin at output `index` of the one fixture transaction, so that a
/// wallet can hold several post-quantum coins from the same transaction.
pub(crate) fn store_pq_coin_at(
    path: &str,
    network_id: u32,
    account: zcash_client_sqlite::AccountUuid,
    seed: &[u8],
    value: zcash_protocol::value::Zatoshis,
    height: zcash_protocol::consensus::BlockHeight,
    index: u32,
) {
    use transparent::bundle::{
        OutPoint,
        pq::{self, Scheme, bonsai::KeyMode},
    };
    use zcash_client_backend::{
        data_api::{AccountSource, WalletRead as _},
        wallet::WalletTransparentOutput,
    };
    use zcash_keys::keys::transparent::pq::{PqKeyIndex, PqKeyOrigin, SeedPqSigner, pq_receiver};
    use zcash_protocol::consensus::Parameters as _;

    let network = crate::parse_network(network_id).expect("network");
    let mut db = WalletDb::for_path(path, network, SystemClock, crate::system_rng()).expect("open");
    let stored = db
        .get_account(account)
        .expect("account lookup")
        .expect("the account exists");
    let AccountSource::Derived { derivation, .. } = stored.source() else {
        panic!("the account is seed derived");
    };
    let public_key = SeedPqSigner::new(secrecy::SecretVec::new(seed.to_vec()))
        .expect("a ZIP 32 seed")
        .public_key(&PqKeyOrigin::zip333(
            network.network_type(),
            derivation.account_index(),
            zip32::Scope::External,
            PqKeyIndex::from_u32(0).expect("a key index"),
            Scheme::BONSAI,
            KeyMode::default(),
        ))
        .expect("a derivable key");
    let receiver = pq_receiver(&public_key);
    let coin = pq::Output::new(
        value,
        pq::Scheme::from_byte(receiver.scheme().to_u8()),
        pq::Commitment::from_bytes(*receiver.commitment()),
    );
    let output = WalletTransparentOutput::from_pq_parts(
        OutPoint::new([9u8; 32], index),
        coin,
        receiver,
        Some(height),
        None,
        None,
        None,
    )
    .expect("the coin matches its receiver");
    db.put_received_transparent_utxo(&output)
        .expect("the coin is stored");
}

/// Stores one coin of `value`, mined at `height`, paying a legacy transparent receiver of `account`
/// in the wallet database at `path`, through `zcashlc_put_utxo` as the SDK stores a fetched UTXO.
///
/// Every call stores the same outpoint, so a wallet holds at most one such coin.
pub(crate) fn store_legacy_utxo(
    path: &str,
    network_id: u32,
    account: zcash_client_sqlite::AccountUuid,
    value: zcash_protocol::value::Zatoshis,
    height: zcash_protocol::consensus::BlockHeight,
) {
    use transparent::address::TransparentAddress;

    let network = crate::parse_network(network_id).expect("network");
    let db = WalletDb::for_path(path, network, SystemClock, crate::system_rng()).expect("open");
    let receivers = db
        .get_transparent_receivers(account, true, false)
        .expect("receivers");
    let TransparentAddress::PublicKeyHash(hash) = *receivers
        .keys()
        .find_map(|receiver| receiver.legacy())
        .expect("a legacy transparent receiver")
    else {
        panic!("the account's receiver is pay-to-public-key-hash");
    };
    // OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG.
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend_from_slice(&hash);
    script.extend_from_slice(&[0x88, 0xac]);
    let txid = [7u8; 32];
    // SAFETY: each pointer is valid for its length for the duration of the call.
    let stored = unsafe {
        crate::zcashlc_put_utxo(
            path.as_ptr(),
            path.len(),
            txid.as_ptr(),
            txid.len(),
            0,
            script.as_ptr(),
            script.len(),
            i64::try_from(value.into_u64()).expect("a value below the maximum amount of money"),
            i32::try_from(u32::from(height)).expect("a height the FFI can carry"),
            network_id,
        )
    };
    assert!(stored, "the coin is stored");
}

/// Snapshot height every synthetic session fixture uses.
///
/// Not an arbitrary number: note selection resolves the voting note version
/// from the snapshot height and `zcash_voting` accepts Ironwood notes at NU6.3,
/// NU7 and NU8 snapshots, so a height below the Ironwood activation is refused before the wallet is
/// read at all. This one is above NU6.3 on mainnet (3_428_143) and testnet
/// (4_134_000) alike, so one constant serves both.
pub(crate) const SYNTHETIC_SNAPSHOT_HEIGHT: u64 = 4_200_000;

/// A prost-encoded lightwalletd `TreeState` for `height` with empty trees.
///
/// Empty `sapling_tree` / `orchard_tree` / `ironwood_tree` strings decode to
/// empty commitment trees rather than failing, so this is a usable anchor and
/// a usable account birthday without carrying real frontier bytes.
pub(crate) fn synthetic_tree_state(height: u64) -> Vec<u8> {
    zcash_client_backend::proto::service::TreeState {
        network: "test".to_string(),
        height,
        hash: "00".repeat(32),
        time: 0,
        sapling_tree: String::new(),
        orchard_tree: String::new(),
        ironwood_tree: String::new(),
    }
    .encode_to_vec()
}

/// [`temp_wallet_db`] plus one account derived from `seed`, whose birthday is
/// [`SYNTHETIC_SNAPSHOT_HEIGHT`], returning the directory guard, the database path and the account.
pub(crate) fn temp_wallet_db_with_seed_account(
    network_id: u32,
    seed: &secrecy::SecretVec<u8>,
) -> (tempfile::TempDir, String, zcash_client_sqlite::AccountUuid) {
    let (dir, path) = temp_wallet_db(network_id);
    let account = add_seed_account(&path, network_id, seed);
    (dir, path, account)
}

/// Adds an account derived from `seed`, at the seed's next unused account index, to the wallet
/// database at `path`, with its birthday at [`SYNTHETIC_SNAPSHOT_HEIGHT`], and returns it.
pub(crate) fn add_seed_account(
    path: &str,
    network_id: u32,
    seed: &secrecy::SecretVec<u8>,
) -> zcash_client_sqlite::AccountUuid {
    // The birthday is the block after the tree state's.
    add_seed_account_born_after(path, network_id, seed, SYNTHETIC_SNAPSHOT_HEIGHT)
}

/// [`add_seed_account`], with the account's birthday at the block after `prior_height`.
pub(crate) fn add_seed_account_born_after(
    path: &str,
    network_id: u32,
    seed: &secrecy::SecretVec<u8>,
    prior_height: u64,
) -> zcash_client_sqlite::AccountUuid {
    let network = crate::parse_network(network_id).expect("network");
    let mut db = WalletDb::for_path(path, network, SystemClock, crate::system_rng()).expect("open");
    let treestate = zcash_client_backend::proto::service::TreeState::decode(
        synthetic_tree_state(prior_height).as_slice(),
    )
    .expect("tree state");
    let birthday = AccountBirthday::from_treestate(treestate, None).expect("birthday");
    let (account, _) = db
        .create_account("seed", seed, &birthday, None)
        .expect("create account");
    account
}

/// [`temp_wallet_db`] plus one UFVK-only account, returning its UUID.
///
/// Two things the voting pipeline needs that an empty wallet cannot give it:
/// an account to select notes for, and a fully scanned height at or above the
/// round snapshot. The account is imported view-only from a UFVK derived off a
/// fixed seed — voting reads through the Orchard viewing key and never spends
/// here — and its birthday is [`SYNTHETIC_SNAPSHOT_HEIGHT`] + 1, which puts the
/// wallet's fully scanned height exactly at the snapshot. The account holds no
/// notes, which is the point: note selection then fails as `NoSpendableNotes`
/// rather than as "no such account".
pub(crate) fn temp_wallet_db_with_account(network_id: u32) -> (tempfile::TempDir, String, String) {
    temp_wallet_db_with_account_scanned_to(network_id, SYNTHETIC_SNAPSHOT_HEIGHT)
}

/// [`temp_wallet_db_with_account`] for a round snapshotted at `snapshot_height`
/// rather than at [`SYNTHETIC_SNAPSHOT_HEIGHT`]: the account's birthday is
/// `snapshot_height` + 1, so the wallet is fully scanned exactly to it.
pub(crate) fn temp_wallet_db_with_account_scanned_to(
    network_id: u32,
    snapshot_height: u64,
) -> (tempfile::TempDir, String, String) {
    let (dir, path) = temp_wallet_db(network_id);
    let network = crate::parse_network(network_id).expect("network");
    let mut db =
        WalletDb::for_path(&path, network, SystemClock, crate::system_rng()).expect("open");

    let usk = zcash_keys::keys::UnifiedSpendingKey::from_seed(
        &network,
        &[7u8; 32],
        zip32::AccountId::ZERO,
    )
    .expect("unified spending key");
    let ufvk = usk.to_unified_full_viewing_key();

    let treestate = zcash_client_backend::proto::service::TreeState::decode(
        synthetic_tree_state(snapshot_height).as_slice(),
    )
    .expect("tree state");
    let birthday = AccountBirthday::from_treestate(treestate, None).expect("birthday");

    let account = db
        .import_account_ufvk("voting", &ufvk, &birthday, AccountPurpose::ViewOnly, None)
        .expect("import account");
    let account_uuid = account.id().expose_uuid().to_string();

    // `zcash_voting` refuses a wallet whose fully scanned height is below the
    // round snapshot, and it derives that height the way `WalletSummary` does:
    // the fully scanned block when there is one, otherwise the block below the
    // wallet birthday. Asserting it here means a change to the birthday or to
    // the synthetic tree state fails at the fixture, naming itself, instead of
    // surfacing as an unrelated refusal in whichever test runs first.
    //
    // The two expressions below restate that derivation rather than call it —
    // the crate's own is private — so this assertion is coupled to it: if a
    // later `zcash_voting` computes the fully scanned height some other way,
    // this fixture agrees with a rule the crate no longer applies, and the
    // mismatch surfaces in the tests that select notes rather than here.
    let scanned = db
        .block_fully_scanned()
        .expect("fully scanned block")
        .map(|meta| meta.block_height())
        .or_else(|| {
            db.get_wallet_birthday()
                .expect("wallet birthday")
                .map(|birthday| birthday - 1)
        })
        .expect("an imported account gives the wallet a birthday");
    assert_eq!(
        u64::from(u32::from(scanned)),
        snapshot_height,
        "fixture wallet is no longer scanned exactly to the voting snapshot"
    );

    (dir, path, account_uuid)
}

/// Serves the compact blocks it holds to a scan.
struct FixtureBlocks(Vec<CompactBlock>);

impl BlockSource for FixtureBlocks {
    type Error = Infallible;

    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<zcash_protocol::consensus::BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> Result<(), ChainError<WalletErrT, Self::Error>>
    where
        F: FnMut(CompactBlock) -> Result<(), ChainError<WalletErrT, Self::Error>>,
    {
        let blocks = self
            .0
            .iter()
            .filter(|block| from_height.is_none_or(|from| block.height() >= from))
            .take(limit.unwrap_or(usize::MAX));
        for block in blocks {
            with_block(block.clone())?;
        }
        Ok(())
    }
}

/// Scans one empty block at `snapshot_height + 1` into the wallet database at `path`, on top of
/// the [`synthetic_tree_state`] at `snapshot_height`, so the wallet is scanned through that block
/// and a proposal can anchor there.
pub(crate) fn scan_empty_block_after(path: &str, network_id: u32, snapshot_height: u64) {
    let network = crate::parse_network(network_id).expect("network");
    let mut db = WalletDb::for_path(path, network, SystemClock, crate::system_rng()).expect("open");
    let from_state = zcash_client_backend::proto::service::TreeState::decode(
        synthetic_tree_state(snapshot_height).as_slice(),
    )
    .expect("tree state")
    .to_chain_state()
    .expect("chain state");
    let block = CompactBlock {
        height: snapshot_height + 1,
        hash: vec![0x11; 32],
        prev_hash: from_state.block_hash().0.to_vec(),
        chain_metadata: Some(ChainMetadata::default()),
        ..CompactBlock::default()
    };
    let height = block.height();
    scan_cached_blocks(
        &network,
        &FixtureBlocks(vec![block]),
        &mut db,
        height,
        &from_state,
        1,
    )
    .expect("scanning the empty block");
}
