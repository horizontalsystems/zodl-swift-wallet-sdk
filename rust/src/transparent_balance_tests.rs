//! The four transparent-balance functions read their target height from the chain tip.
//!
//! The wallet's own `get_target_and_anchor_heights` also needs an anchor, which exists only once
//! the scan has caught up to the policy depth. These functions never use the anchor, so a scan
//! that trails the tip, or has not started, must not make them fail.

use std::num::NonZeroU32;

use transparent::address::TransparentAddress;
use uuid::Uuid;
use zcash_client_backend::{data_api::WalletRead, encoding::AddressCodec};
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
        let taddr: TransparentAddress = *receivers.keys().next().expect("a transparent receiver");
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
