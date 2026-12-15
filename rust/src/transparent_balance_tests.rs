//! The four transparent-balance functions read their target height from the chain tip.
//!
//! The wallet's own `get_target_and_anchor_heights` also needs an anchor, which exists only once
//! the scan has caught up to the policy depth. These functions never use the anchor, so a scan
//! that trails the tip, or has not started, must not make them fail.

use std::num::NonZeroU32;

use transparent::address::TransparentAddress;
use uuid::Uuid;
use zcash_client_backend::{
    address::TransparentReceiver, data_api::WalletRead, encoding::AddressCodec,
};
use zcash_client_sqlite::{WalletDb, util::SystemClock};

use crate::{
    NETWORK_ID_MAINNET, ffi, parse_network, system_rng, zcashlc_get_total_transparent_balance,
    zcashlc_get_total_transparent_balance_for_account, zcashlc_get_verified_transparent_balance,
    zcashlc_get_verified_transparent_balance_for_account, zcashlc_propose_shielding,
    zcashlc_put_utxo, zcashlc_update_chain_tip,
};

/// A height above the fixture account's birthday.
const CHAIN_TIP: i32 = 4_200_100;

struct Fixture {
    _dir: tempfile::TempDir,
    path: String,
    account: [u8; 16],
    address: std::ffi::CString,
    script: Vec<u8>,
}

impl Fixture {
    fn new() -> Self {
        let (dir, path, account) =
            crate::test_support::temp_wallet_db_with_account(NETWORK_ID_MAINNET);
        let account_uuid = Uuid::parse_str(&account).expect("uuid");
        let network = parse_network(NETWORK_ID_MAINNET).expect("network");
        let db = WalletDb::for_path(&path, network, SystemClock, system_rng()).expect("open");
        let account_id =
            crate::account_uuid_from_bytes(account_uuid.as_bytes().as_ptr()).expect("account id");
        let receivers = db
            .get_transparent_receivers(account_id, true, false)
            .expect("receivers");
        let taddr: TransparentAddress = *receivers
            .keys()
            .find_map(|receiver| receiver.legacy())
            .expect("a legacy transparent receiver");
        let address = std::ffi::CString::new(taddr.encode(&network)).expect("address");
        let TransparentAddress::PublicKeyHash(hash) = taddr else {
            panic!("the fixture account's receiver is pay-to-public-key-hash");
        };
        // OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG.
        let mut script = vec![0x76, 0xa9, 0x14];
        script.extend_from_slice(&hash);
        script.extend_from_slice(&[0x88, 0xac]);
        Self {
            _dir: dir,
            path,
            account: account_uuid.into_bytes(),
            address,
            script,
        }
    }

    fn put_utxo(&self, value: i64, height: i32) {
        let txid = [7u8; 32];
        let ok = unsafe {
            zcashlc_put_utxo(
                self.path.as_ptr(),
                self.path.len(),
                txid.as_ptr(),
                txid.len(),
                0,
                self.script.as_ptr(),
                self.script.len(),
                value,
                height,
                NETWORK_ID_MAINNET,
            )
        };
        assert!(ok, "put utxo");
    }

    fn propose_shielding(&self) -> *mut ffi::BoxedSlice {
        unsafe {
            zcashlc_propose_shielding(
                self.path.as_ptr(),
                self.path.len(),
                self.account.as_ptr(),
                std::ptr::null(),
                100_000,
                std::ptr::null(),
                NETWORK_ID_MAINNET,
                ffi::ConfirmationsPolicy {
                    trusted: 1,
                    untrusted: 2,
                    allow_zero_conf_shielding: true,
                },
            )
        }
    }

    fn set_chain_tip(&self) {
        let ok = unsafe {
            zcashlc_update_chain_tip(
                self.path.as_ptr(),
                self.path.len(),
                CHAIN_TIP,
                NETWORK_ID_MAINNET,
            )
        };
        assert!(ok, "chain tip update");
    }

    fn balances(&self) -> [i64; 4] {
        // Two confirmations is a value `ConfirmationsPolicy::try_from` accepts.
        let policy = || ffi::ConfirmationsPolicy {
            trusted: 1,
            untrusted: 2,
            allow_zero_conf_shielding: true,
        };
        unsafe {
            [
                zcashlc_get_verified_transparent_balance(
                    self.path.as_ptr(),
                    self.path.len(),
                    self.address.as_ptr(),
                    NETWORK_ID_MAINNET,
                    policy(),
                ),
                zcashlc_get_verified_transparent_balance_for_account(
                    self.path.as_ptr(),
                    self.path.len(),
                    NETWORK_ID_MAINNET,
                    self.account.as_ptr(),
                    policy(),
                ),
                zcashlc_get_total_transparent_balance(
                    self.path.as_ptr(),
                    self.path.len(),
                    self.address.as_ptr(),
                    NETWORK_ID_MAINNET,
                ),
                zcashlc_get_total_transparent_balance_for_account(
                    self.path.as_ptr(),
                    self.path.len(),
                    NETWORK_ID_MAINNET,
                    self.account.as_ptr(),
                ),
            ]
        }
    }
}

#[test]
fn transparent_balances_need_only_a_known_chain_tip() {
    let fixture = Fixture::new();
    fixture.set_chain_tip();

    let network = parse_network(NETWORK_ID_MAINNET).expect("network");
    let db = WalletDb::for_path(&fixture.path, network, SystemClock, system_rng()).expect("open");
    assert!(
        db.get_target_and_anchor_heights(NonZeroU32::MIN)
            .expect("heights")
            .is_none(),
        "with nothing scanned the wallet has no anchor, which is the case under test"
    );

    // An account with no outputs reads 0, and `-1` is the error value.
    assert_eq!(fixture.balances(), [0, 0, 0, 0]);
}

#[test]
fn transparent_balances_count_a_utxo_while_the_scan_trails_the_tip() {
    let fixture = Fixture::new();
    fixture.set_chain_tip();
    fixture.put_utxo(150_000, CHAIN_TIP - 50);

    let network = parse_network(NETWORK_ID_MAINNET).expect("network");
    let db = WalletDb::for_path(&fixture.path, network, SystemClock, system_rng()).expect("open");
    assert!(
        db.get_target_and_anchor_heights(NonZeroU32::MIN)
            .expect("heights")
            .is_none(),
        "with nothing scanned the wallet has no anchor, which is the case under test"
    );

    // The UTXO is mined below the target, so the verified balances count it as well as the totals.
    assert_eq!(fixture.balances(), [150_000; 4]);
}

#[test]
fn proposing_a_shielding_with_nothing_to_shield_returns_no_proposal_while_the_scan_trails_the_tip()
{
    let fixture = Fixture::new();
    fixture.set_chain_tip();

    let proposal = fixture.propose_shielding();

    // Null signals an error, and an empty slice signals that there is no proposal.
    assert!(
        !proposal.is_null(),
        "nothing to shield is not an error while the scan trails the tip"
    );
    assert!(unsafe { (*proposal).as_slice() }.is_empty());
    unsafe { crate::ffi::zcashlc_free_boxed_slice(proposal) };
}

#[test]
fn transparent_balances_fail_without_a_chain_tip() {
    let fixture = Fixture::new();

    // Importing the account queues its birthday range, and the wallet reads its chain tip off
    // that queue, so a freshly imported wallet already knows a tip. Emptying the queue is how a
    // wallet that has not yet learned the tip looks.
    rusqlite::Connection::open(&fixture.path)
        .expect("open")
        .execute("DELETE FROM scan_queue", [])
        .expect("clear scan queue");

    assert_eq!(fixture.balances(), [-1, -1, -1, -1]);
}

/// The listing returns the account's legacy receivers and nothing else: a post-quantum receiver
/// has no transparent address encoding.
#[test]
fn listing_transparent_receivers_returns_legacy_receivers_only() {
    let seed = secrecy::SecretVec::new(vec![0xA5; 32]);
    let (_dir, path, account) =
        crate::test_support::temp_wallet_db_with_seed_account(crate::NETWORK_ID_TESTNET, &seed);
    crate::test_support::provision_pq_receivers(
        &path,
        crate::NETWORK_ID_TESTNET,
        account,
        secrecy::ExposeSecret::expose_secret(&seed),
    );
    let network = parse_network(crate::NETWORK_ID_TESTNET).expect("network");
    let db = WalletDb::for_path(&path, network, SystemClock, system_rng()).expect("open");
    let stored = db
        .get_transparent_receivers(account, true, false)
        .expect("receivers");
    let legacy_count = stored
        .keys()
        .filter(|receiver| receiver.is_legacy())
        .count();
    assert!(legacy_count > 0, "the account has legacy receivers");
    let account_bytes = account.expose_uuid().into_bytes();

    let listed = unsafe {
        crate::zcashlc_list_transparent_receivers(
            path.as_ptr(),
            path.len(),
            account_bytes.as_ptr(),
            crate::NETWORK_ID_TESTNET,
        )
    };

    assert!(!listed.is_null(), "the listing succeeds");
    let encodings = unsafe { &*listed }.encodings();
    unsafe { crate::ffi::zcashlc_free_keys(listed) };
    assert_eq!(encodings.len(), legacy_count);
    for encoding in &encodings {
        TransparentAddress::decode(&network, encoding).expect("a transparent address");
    }
}

/// A request for a post-quantum receiver names no address; one for a legacy receiver names its
/// encoding.
#[test]
fn a_request_for_a_pq_receiver_names_no_address() {
    use transparent::bundle::pq::{Scheme, bonsai::KeyMode};
    use zcash_keys::keys::transparent::pq::{PqKeyIndex, PqKeyOrigin, SeedPqSigner, pq_receiver};
    use zcash_protocol::consensus::Parameters as _;

    let network = parse_network(crate::NETWORK_ID_TESTNET).expect("network");
    let origin = PqKeyOrigin::zip333(
        network.network_type(),
        zip32::AccountId::ZERO,
        zip32::Scope::External,
        PqKeyIndex::from_u32(0).expect("a key index"),
        Scheme::BONSAI,
        KeyMode::default(),
    );
    let public_key = SeedPqSigner::new(secrecy::SecretVec::new(vec![0xA5; 32]))
        .expect("a ZIP 32 seed")
        .public_key(&origin)
        .expect("a derivable key");
    let pq = TransparentReceiver::from(pq_receiver(&public_key));
    let legacy = TransparentAddress::PublicKeyHash([7; 20]);

    assert_eq!(crate::legacy_request_address(&pq, &network), None);
    assert_eq!(
        crate::legacy_request_address(&TransparentReceiver::from(legacy), &network),
        Some(legacy.encode(&network)),
    );
}

/// A testnet wallet whose account has its post-quantum receivers provisioned, holding one legacy
/// UTXO of `LEGACY_VALUE` and one post-quantum coin of `PQ_VALUE`, depending on the test.
struct PqFixture {
    _dir: tempfile::TempDir,
    path: String,
    account: [u8; 16],
}

const LEGACY_VALUE: i64 = 50_000;
const PQ_VALUE: i64 = 70_000;
/// Below both coin values, so the threshold never decides which coins are shielded.
const SHIELDING_THRESHOLD: u64 = 10_000;
const PQ_SEED: [u8; 32] = [0xA5; 32];

impl PqFixture {
    fn new(with_legacy: bool, with_pq: bool) -> Self {
        let seed = secrecy::SecretVec::new(PQ_SEED.to_vec());
        let (dir, path, account) =
            crate::test_support::temp_wallet_db_with_seed_account(crate::NETWORK_ID_TESTNET, &seed);
        crate::test_support::provision_pq_receivers(
            &path,
            crate::NETWORK_ID_TESTNET,
            account,
            &PQ_SEED,
        );
        let network = parse_network(crate::NETWORK_ID_TESTNET).expect("network");
        let ok = unsafe {
            zcashlc_update_chain_tip(
                path.as_ptr(),
                path.len(),
                CHAIN_TIP,
                crate::NETWORK_ID_TESTNET,
            )
        };
        assert!(ok, "chain tip update");
        let mined = zcash_protocol::consensus::BlockHeight::from_u32(CHAIN_TIP as u32 - 50);
        if with_legacy {
            let db = WalletDb::for_path(&path, network, SystemClock, system_rng()).expect("open");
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
            let ok = unsafe {
                zcashlc_put_utxo(
                    path.as_ptr(),
                    path.len(),
                    txid.as_ptr(),
                    txid.len(),
                    0,
                    script.as_ptr(),
                    script.len(),
                    LEGACY_VALUE,
                    CHAIN_TIP - 50,
                    crate::NETWORK_ID_TESTNET,
                )
            };
            assert!(ok, "put utxo");
        }
        if with_pq {
            crate::test_support::store_pq_coin(
                &path,
                crate::NETWORK_ID_TESTNET,
                account,
                &PQ_SEED,
                zcash_protocol::value::Zatoshis::from_nonnegative_i64(PQ_VALUE).expect("value"),
                mined,
            );
        }
        Self {
            _dir: dir,
            path,
            account: account.expose_uuid().into_bytes(),
        }
    }

    fn total(&self) -> i64 {
        unsafe {
            zcashlc_get_total_transparent_balance_for_account(
                self.path.as_ptr(),
                self.path.len(),
                crate::NETWORK_ID_TESTNET,
                self.account.as_ptr(),
            )
        }
    }

    fn propose_shielding(&self) -> *mut ffi::BoxedSlice {
        unsafe {
            zcashlc_propose_shielding(
                self.path.as_ptr(),
                self.path.len(),
                self.account.as_ptr(),
                std::ptr::null(),
                SHIELDING_THRESHOLD,
                std::ptr::null(),
                crate::NETWORK_ID_TESTNET,
                ffi::ConfirmationsPolicy {
                    trusted: 1,
                    untrusted: 2,
                    allow_zero_conf_shielding: true,
                },
            )
        }
    }
}

#[test]
fn total_transparent_balance_excludes_pq_coins() {
    let fixture = PqFixture::new(true, true);

    assert_eq!(fixture.total(), LEGACY_VALUE);
}

/// The wallet's balances name both receivers, and shielding spends from the legacy one alone.
#[test]
fn shielding_never_names_a_pq_receiver() {
    let fixture = PqFixture::new(true, true);
    let network = parse_network(crate::NETWORK_ID_TESTNET).expect("network");
    let db = WalletDb::for_path(&fixture.path, network, SystemClock, system_rng()).expect("open");
    let account = zcash_client_sqlite::AccountUuid::from_uuid(Uuid::from_bytes(fixture.account));
    let balances = db
        .get_transparent_balances(
            account,
            crate::transparent_target_height(&db).expect("target height"),
            zcash_client_backend::data_api::wallet::ConfirmationsPolicy::new_symmetrical(
                NonZeroU32::MIN,
                true,
            ),
        )
        .expect("balances");
    assert!(
        balances.keys().any(|receiver| !receiver.is_legacy()),
        "the wallet's balances include the post-quantum coin"
    );

    let sources = crate::shielding_sources(
        balances.clone(),
        None,
        zcash_protocol::value::Zatoshis::const_from_u64(SHIELDING_THRESHOLD),
    );

    assert_eq!(sources.len(), 1);
    let source = TransparentReceiver::from(sources[0]);
    let (_, balance) = &balances[&source];
    assert_eq!(
        balance.total().into_u64(),
        u64::try_from(LEGACY_VALUE).expect("non-negative")
    );
}

#[test]
fn shielding_with_only_pq_coins_proposes_nothing() {
    let fixture = PqFixture::new(false, true);

    let proposal = fixture.propose_shielding();

    assert!(!proposal.is_null(), "nothing to shield is not an error");
    assert!(unsafe { (*proposal).as_slice() }.is_empty());
    unsafe { crate::ffi::zcashlc_free_boxed_slice(proposal) };
}
