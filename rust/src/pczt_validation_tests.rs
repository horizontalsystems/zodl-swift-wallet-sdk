//! A PCZT whose bytes decode but fail upstream validation must give a clear error from every FFI
//! that takes PCZT bytes, and never panic across the FFI boundary.
//!
//! `Pczt::parse` validates what it decodes, so such bytes are refused where the FFI parses them;
//! the roles that take a parsed PCZT (`Prover::new`, `Updater::new` and the rest) re-validate it
//! and are fallible too, but cannot be reached with bytes. These tests pin the behaviour a caller
//! sees: the documented failure value, and a last-error message that says the PCZT is invalid.

use std::ffi::{CStr, c_char};

use pczt::{Pczt, ValidationError};
use secp256k1::{PublicKey, SecretKey};
use transparent::{
    address::TransparentAddress,
    bundle::{OutPoint, TxOut},
};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
};
use zcash_protocol::{
    consensus::{BlockHeight, Network},
    value::Zatoshis,
};

use crate::{
    NETWORK_ID_TESTNET, zcashlc_add_proofs_to_pczt, zcashlc_clear_last_error,
    zcashlc_error_message_utf8, zcashlc_extract_and_store_from_pczt, zcashlc_last_error_length,
    zcashlc_pczt_requires_sapling_proofs, zcashlc_redact_pczt_for_signer,
};

/// Bytes `Pczt::parse` refuses with [`ValidationError::RepeatedOutpoint`]: a transparent-only
/// PCZT whose two inputs spend the same outpoint.
///
/// The valid PCZT is built with two distinct outpoints, since the builder and `Pczt::serialize`
/// both refuse the repeat. The repeat is then written into the JSON form of its v2 encoding, which
/// is not validated when it is serialized, the way pczt-ledger's tests patch a PCZT.
fn pczt_with_a_repeated_outpoint() -> Vec<u8> {
    let secret = SecretKey::from_byte_array([0x42; 32]).expect("a valid secret key");
    let pubkey = PublicKey::from_secret_key(&secret);
    let spent_from = TransparentAddress::from_pubkey(&pubkey);

    let mut builder = Builder::new(
        Network::TestNetwork,
        BlockHeight::from_u32(1_900_000),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding {
                bundle_required: false,
                pad_to_minimum: None,
            },
            ironwood_padding: BundlePadding {
                bundle_required: false,
                pad_to_minimum: None,
            },
        },
    );
    for index in 0..2 {
        builder
            .add_transparent_p2pkh_input(
                pubkey,
                OutPoint::new([1u8; 32], index),
                TxOut::new(
                    Zatoshis::const_from_u64(100_000),
                    spent_from.script().into(),
                ),
            )
            .expect("a transparent input");
    }
    builder
        .add_transparent_output(&spent_from, Zatoshis::const_from_u64(190_000))
        .expect("a transparent output");
    let parts = builder
        .build_for_pczt(crate::system_rng(), &zip317::FeeRule::standard())
        .expect("build_for_pczt");
    let valid =
        pczt::roles::creator::Creator::build_from_parts(parts.pczt_parts).expect("a valid PCZT");

    let v2 = pczt::v2::Pczt::try_from(valid).expect("encodes as PCZT v2");
    let mut json = serde_json::to_value(&v2).expect("a PCZT without transparent maps is JSON");
    let inputs = &mut json["transparent"]["inputs"];
    assert_eq!(inputs.as_array().map(Vec::len), Some(2));
    inputs[1]["prevout_index"] = inputs[0]["prevout_index"].clone();
    let patched: pczt::v2::Pczt = serde_json::from_value(json).expect("the patched form decodes");

    let bytes = patched.serialize();
    assert!(
        matches!(
            Pczt::parse(&bytes),
            Err(pczt::ParseError::InvalidPczt(
                ValidationError::RepeatedOutpoint
            ))
        ),
        "the fixture must be refused for the repeated outpoint, and for nothing else"
    );
    bytes
}

/// The [`ValidationError`] `Pczt::parse` gives for [`pczt_with_a_repeated_outpoint`], for tests
/// elsewhere that need a real one.
pub(crate) fn a_validation_error() -> ValidationError {
    match Pczt::parse(&pczt_with_a_repeated_outpoint()) {
        Err(pczt::ParseError::InvalidPczt(error)) => error,
        other => panic!("the fixture must be refused as an invalid PCZT, got {other:?}"),
    }
}

/// The FFI's last-error message, lowercased, for the call that has just failed.
fn last_error() -> String {
    let length = zcashlc_last_error_length();
    assert!(length > 0, "the call must leave a last-error message");
    let mut buffer = vec![0 as c_char; length as usize];
    assert!(unsafe { zcashlc_error_message_utf8(buffer.as_mut_ptr(), length) } > 0);
    unsafe { CStr::from_ptr(buffer.as_ptr()) }
        .to_string_lossy()
        .to_lowercase()
}

fn assert_says_the_pczt_is_invalid(message: &str) {
    assert!(message.contains("invalid"), "unexpected message: {message}");
}

#[test]
fn the_fixture_is_a_pczt_that_parses_only_as_an_error() {
    // Asserted by the helper; this makes a regression in the fixture fail on its own.
    assert!(!pczt_with_a_repeated_outpoint().is_empty());
}

#[test]
fn redacting_an_invalid_pczt_fails_cleanly() {
    let bytes = pczt_with_a_repeated_outpoint();
    zcashlc_clear_last_error();
    let redacted = unsafe { zcashlc_redact_pczt_for_signer(bytes.as_ptr(), bytes.len()) };
    assert!(redacted.is_null());
    assert_says_the_pczt_is_invalid(&last_error());
}

#[test]
fn an_invalid_pczt_requires_no_sapling_proofs() {
    let bytes = pczt_with_a_repeated_outpoint();
    zcashlc_clear_last_error();
    assert!(!unsafe { zcashlc_pczt_requires_sapling_proofs(bytes.as_ptr(), bytes.len()) });
    assert_says_the_pczt_is_invalid(&last_error());
}

#[test]
fn adding_proofs_to_an_invalid_pczt_fails_cleanly() {
    let bytes = pczt_with_a_repeated_outpoint();
    zcashlc_clear_last_error();
    let proven = unsafe {
        zcashlc_add_proofs_to_pczt(
            bytes.as_ptr(),
            bytes.len(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
        )
    };
    assert!(proven.is_null());
    assert_says_the_pczt_is_invalid(&last_error());
}

#[test]
fn reading_the_txid_of_an_invalid_pczt_fails_cleanly() {
    let bytes = pczt_with_a_repeated_outpoint();
    let mut txid = [0xAAu8; 32];
    zcashlc_clear_last_error();
    assert!(!unsafe {
        crate::pczt_txid::zcashlc_pczt_txid(bytes.as_ptr(), bytes.len(), txid.as_mut_ptr())
    });
    assert_eq!(txid, [0xAAu8; 32], "nothing is written on failure");
    assert_says_the_pczt_is_invalid(&last_error());
}

#[test]
fn extracting_an_invalid_pczt_fails_cleanly() {
    let (_dir, path) = crate::test_support::temp_wallet_db(NETWORK_ID_TESTNET);
    let bytes = pczt_with_a_repeated_outpoint();
    zcashlc_clear_last_error();
    let txid = unsafe {
        zcashlc_extract_and_store_from_pczt(
            path.as_ptr(),
            path.len(),
            NETWORK_ID_TESTNET,
            bytes.as_ptr(),
            bytes.len(),
            bytes.as_ptr(),
            bytes.len(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
        )
    };
    assert!(txid.is_null());
    assert_says_the_pczt_is_invalid(&last_error());
}

#[test]
fn building_a_keystone_request_from_an_invalid_pczt_fails_cleanly() {
    let bytes = pczt_with_a_repeated_outpoint();
    let pczts = [bytes.as_ptr()];
    let lens = [bytes.len()];
    let request_id = [7u8; 16];
    zcashlc_clear_last_error();
    let parts = unsafe {
        crate::migration::zcashlc_migration_keystone_build_sign_batch_qr_parts(
            request_id.as_ptr(),
            request_id.len(),
            pczts.as_ptr(),
            lens.as_ptr(),
            1,
            200,
        )
    };
    assert!(parts.is_null());
    assert_says_the_pczt_is_invalid(&last_error());
}

#[test]
fn applying_keystone_signatures_to_an_invalid_pczt_fails_cleanly() {
    let bytes = pczt_with_a_repeated_outpoint();
    let ids = [0u32];
    let pczts = [bytes.as_ptr()];
    let lens = [bytes.len()];
    // One empty signature set, so the count matches and the PCZT itself is what is refused.
    let response = pczt::roles::signer::batch::BatchSignResponse::new(vec![Vec::new()])
        .serialize()
        .expect("serialize a batch sign response");
    zcashlc_clear_last_error();
    let signed = unsafe {
        crate::migration::zcashlc_migration_keystone_apply_batch_signatures(
            ids.as_ptr(),
            ids.len(),
            pczts.as_ptr(),
            lens.as_ptr(),
            response.as_ptr(),
            response.len(),
            NETWORK_ID_TESTNET,
        )
    };
    assert!(signed.is_null());
    assert_says_the_pczt_is_invalid(&last_error());
}

/// Starts a Ledger signing session on `pczt` and returns the kind and the lowercased reason of the
/// Ledger error it fails with.
fn ledger_session_refusal(pczt: &[u8]) -> (u32, String) {
    let (_dir, path, account) =
        crate::test_support::temp_wallet_db_with_account(NETWORK_ID_TESTNET);
    let account = uuid::Uuid::parse_str(&account)
        .expect("a uuid")
        .into_bytes();
    // A `GET_FIRMWARE_VERSION` reply from a current device: payload, then status word 0x9000.
    // 3.12.0, the oldest app a session starts on.
    let firmware_reply = [0x38, 0x30, 3, 12, 0, 2, 3, 22, 0x90, 0x00];
    let identity = c"tpk0-0664357ce23cfc75503e4b9f963dd88756bb0708657298d038a90fa757f01c5d";

    zcashlc_clear_last_error();
    let session = unsafe {
        crate::ledger::zcashlc_ledger_sign_session_new(
            path.as_ptr(),
            path.len(),
            NETWORK_ID_TESTNET,
            account.as_ptr(),
            pczt.as_ptr(),
            pczt.len(),
            identity.as_ptr(),
            0,
            firmware_reply.as_ptr(),
            firmware_reply.len(),
            std::ptr::null(),
            0,
        )
    };
    assert!(session.is_null());

    let error = crate::ledger::zcashlc_ledger_take_last_error();
    assert!(!error.is_null(), "the failure must be reported");
    let kind = unsafe { (*error).kind };
    let reason = unsafe { CStr::from_ptr((*error).reason) }
        .to_string_lossy()
        .to_lowercase();
    unsafe { crate::ledger::zcashlc_ledger_free_error(error) };
    (kind, reason)
}

/// The reason is a constant: the crate's rendering of the validation error is not used.
#[test]
fn starting_a_ledger_session_on_an_invalid_pczt_fails_cleanly() {
    let (kind, reason) = ledger_session_refusal(&pczt_with_a_repeated_outpoint());

    assert_eq!(kind, crate::ledger::LedgerErrorKind::InvalidInput as u32);
    assert_says_the_pczt_is_invalid(&reason);
    assert_eq!(reason, "the pczt is invalid");
}

/// Bytes that do not decode as a PCZT at all are not called invalid: the PCZT could not be parsed.
#[test]
fn starting_a_ledger_session_on_bytes_that_are_not_a_pczt_fails_as_unparsed() {
    let (kind, reason) = ledger_session_refusal(b"not a pczt");

    assert_eq!(kind, crate::ledger::LedgerErrorKind::InvalidInput as u32);
    assert_eq!(reason, "the pczt could not be parsed");
}
