//! The voting C functions in a build without the `voting` feature.
//!
//! The header declares every `zcashlc_voting_*` function whatever the features, so a build without
//! voting still has to export each symbol, with the same signature, for the Swift SDK to link. Each
//! one here fails the way the real entry point fails on an error of its own: it records "voting is
//! disabled in this build" in the last-error slot and returns that entry point's failure value
//! (null, `-1` or `false`). The five that return nothing, the three frees among them, record the
//! same error and do nothing else: no voting value exists for them to act on. None of them reads
//! its arguments, so the real entry point's safety contract is the only one a caller has to keep.
//!
//! The parameter names are the real ones, so each signature reads as the one it stands in for.
#![allow(
    unused_variables,
    clippy::missing_safety_doc,
    clippy::too_many_arguments
)]

use ffi_helpers::panic::catch_panic;

use crate::{unwrap_exc_or, unwrap_exc_or_null};

/// What every function here leaves in the last-error slot.
const DISABLED: &str = "voting is disabled in this build";

/// Fails through `catch_panic`, the path the voting entry points report their own errors through,
/// so the caller's `unwrap_exc_or` or `unwrap_exc_or_null` returns that entry point's failure value
/// and the reason is in the last-error slot.
fn disabled<T>() -> Result<T, ()> {
    catch_panic(|| Err(anyhow::anyhow!(DISABLED)))
}

/// The voting hotkey, never produced without voting.
pub struct FfiVotingHotkey {
    _private: (),
}

/// The sidecar store handle, never opened without voting.
pub struct VotingDatabaseHandle {
    _private: (),
}

/// The per-round session handle, never opened without voting.
pub struct VotingSessionHandle {
    _private: (),
}

/// The host's event callback, never called without voting.
type EventCallback =
    Option<unsafe extern "C" fn(context: *mut std::ffi::c_void, json: *const u8, json_len: usize)>;

// Key and round-id derivation (`voting/keys.rs`).

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_extract_orchard_fvk_from_ufvk(
    ufvk_str: *const u8,
    ufvk_str_len: usize,
    network_id: u32,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_extract_nc_root(
    tree_state_bytes: *const u8,
    tree_state_bytes_len: usize,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_derive_round_id(
    created_at_height: u64,
    snapshot_blockhash: *const u8,
    snapshot_blockhash_len: usize,
    proposals_hash: *const u8,
    proposals_hash_len: usize,
    vote_end_time: u64,
    nullifier_imt_root: *const u8,
    nullifier_imt_root_len: usize,
    nc_root: *const u8,
    nc_root_len: usize,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

// Hotkeys (`voting/hotkey.rs`, `voting/ffi_types.rs`).

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_generate_hotkey(network_id: u32) -> *mut FfiVotingHotkey {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_hotkey_from_stored_secret(
    stored_secret: *const u8,
    stored_secret_len: usize,
    network_id: u32,
) -> *mut FfiVotingHotkey {
    unwrap_exc_or_null(disabled())
}

/// Frees nothing: no hotkey exists to free in a build without voting.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_free_hotkey(ptr: *mut FfiVotingHotkey) {
    unwrap_exc_or(disabled(), ())
}

// The process-wide proving runtime (`voting/runtime.rs`).

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_configure(
    policy_json: *const u8,
    policy_json_len: usize,
) -> i32 {
    unwrap_exc_or(disabled(), -1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_warm_proving_caches() -> i32 {
    unwrap_exc_or(disabled(), -1)
}

// The sidecar store (`voting/store_ffi.rs`).

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_db_open(
    path: *const u8,
    path_len: usize,
    network_id: u32,
) -> *mut VotingDatabaseHandle {
    unwrap_exc_or_null(disabled())
}

/// Frees nothing: no store handle exists to free in a build without voting.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_db_free(ptr: *mut VotingDatabaseHandle) {
    unwrap_exc_or(disabled(), ())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_set_wallet_id(
    db: *mut VotingDatabaseHandle,
    wallet_id: *const u8,
    wallet_id_len: usize,
) -> i32 {
    unwrap_exc_or(disabled(), -1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_list_rounds(
    db: *mut VotingDatabaseHandle,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_round_plan(
    db: *mut VotingDatabaseHandle,
    round_id: *const u8,
    round_id_len: usize,
    proposal_ids_json: *const u8,
    proposal_ids_json_len: usize,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_pending_share_rounds(
    db: *mut VotingDatabaseHandle,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_reset_vote_tree(
    db: *mut VotingDatabaseHandle,
    round_id: *const u8,
    round_id_len: usize,
) -> i32 {
    unwrap_exc_or(disabled(), -1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_reset_session_state(
    db: *mut VotingDatabaseHandle,
    round_id: *const u8,
    round_id_len: usize,
) -> i32 {
    unwrap_exc_or(disabled(), -1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_delete_round(
    db: *mut VotingDatabaseHandle,
    round_id: *const u8,
    round_id_len: usize,
    discard_recovery: bool,
) -> i32 {
    unwrap_exc_or(disabled(), -1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_delete_skipped_bundles(
    db: *mut VotingDatabaseHandle,
    round_id: *const u8,
    round_id_len: usize,
    keep_count: u32,
) -> i64 {
    unwrap_exc_or(disabled(), -1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_retry_blocked_combined_cast(
    db: *mut VotingDatabaseHandle,
    round_id: *const u8,
    round_id_len: usize,
    bundle_index: u32,
) -> i32 {
    unwrap_exc_or(disabled(), -1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_clear_ballot_intents(
    db: *mut VotingDatabaseHandle,
    round_id: *const u8,
    round_id_len: usize,
    proposal_ids_json: *const u8,
    proposal_ids_json_len: usize,
) -> i32 {
    unwrap_exc_or(disabled(), -1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_get_keystone_signatures(
    db: *mut VotingDatabaseHandle,
    round_id: *const u8,
    round_id_len: usize,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_validate_round_id(
    round_id: *const u8,
    round_id_len: usize,
) -> bool {
    unwrap_exc_or(disabled(), false)
}

// The per-round session (`voting/session_ffi.rs`).

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_open(
    db: *mut VotingDatabaseHandle,
    inputs_json: *const u8,
    inputs_json_len: usize,
    binding_json: *const u8,
    binding_json_len: usize,
    tor: *const crate::tor::TorRuntime,
    is_custom_server: bool,
    epoch: u64,
) -> *mut VotingSessionHandle {
    unwrap_exc_or_null(disabled())
}

/// Frees nothing: no session handle exists to free in a build without voting.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_free(ptr: *mut VotingSessionHandle) {
    unwrap_exc_or(disabled(), ())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_plan(
    session: *mut VotingSessionHandle,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_set_ballot_intents(
    session: *mut VotingSessionHandle,
    intents_json: *const u8,
    intents_json_len: usize,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_setup_bundles(
    session: *mut VotingSessionHandle,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_eligibility(
    session: *mut VotingSessionHandle,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_sync_vote_tree(
    session: *mut VotingSessionHandle,
    node_url: *const u8,
    node_url_len: usize,
) -> i64 {
    unwrap_exc_or(disabled(), -1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_precompute_pir(
    session: *mut VotingSessionHandle,
    bundle_index: u32,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_precompute_delegation_proof(
    session: *mut VotingSessionHandle,
    bundle_index: u32,
    callback: EventCallback,
    context: *mut std::ffi::c_void,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_keystone_signing_requests(
    session: *mut VotingSessionHandle,
    bundle_indices_json: *const u8,
    bundle_indices_json_len: usize,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_store_keystone_signatures(
    session: *mut VotingSessionHandle,
    entries_json: *const u8,
    entries_json_len: usize,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_run(
    session: *mut VotingSessionHandle,
    host_json: *const u8,
    host_json_len: usize,
    signer_json: *const u8,
    signer_json_len: usize,
    policy_json: *const u8,
    policy_json_len: usize,
    callback: EventCallback,
    context: *mut std::ffi::c_void,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_track_shares(
    session: *mut VotingSessionHandle,
    host_json: *const u8,
    host_json_len: usize,
    policy_json: *const u8,
    policy_json_len: usize,
    callback: EventCallback,
    context: *mut std::ffi::c_void,
) -> *mut crate::ffi::BoxedSlice {
    unwrap_exc_or_null(disabled())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_cancel(session: *mut VotingSessionHandle) {
    unwrap_exc_or(disabled(), ())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_set_epoch(
    session: *mut VotingSessionHandle,
    epoch: u64,
) {
    unwrap_exc_or(disabled(), ())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_voting_session_update_host_configuration(
    session: *mut VotingSessionHandle,
    host_json: *const u8,
    host_json_len: usize,
) -> i32 {
    unwrap_exc_or(disabled(), -1)
}

#[cfg(all(test, not(feature = "voting")))]
mod tests {
    use std::ptr::{null, null_mut};

    use super::*;

    /// Take the last FFI error recorded on this thread, as its `Display` text.
    fn last_error_string() -> String {
        ffi_helpers::error_handling::take_last_error()
            .expect("an error in the last-error slot")
            .to_string()
    }

    /// Call one entry point and check both halves of its failure: the value it
    /// returns on error, and the reason it leaves in the last-error slot.
    ///
    /// Taking the error empties the slot, so every call is checked against a
    /// message it recorded itself rather than one an earlier call left behind.
    macro_rules! assert_disabled {
        ($call:expr, $failure:expr) => {{
            let returned = unsafe { $call };
            assert_eq!(returned, $failure, "{} return value", stringify!($call));
            assert_eq!(
                last_error_string(),
                "voting is disabled in this build",
                "{} last error",
                stringify!($call)
            );
        }};
    }

    #[test]
    fn every_voting_entry_point_reports_disabled() {
        ffi_helpers::error_handling::clear_last_error();

        // Key and round-id derivation.
        assert_disabled!(
            zcashlc_voting_extract_orchard_fvk_from_ufvk(null(), 0, 0),
            null_mut()
        );
        assert_disabled!(zcashlc_voting_extract_nc_root(null(), 0), null_mut());
        assert_disabled!(
            zcashlc_voting_derive_round_id(0, null(), 0, null(), 0, 0, null(), 0, null(), 0),
            null_mut()
        );

        // Hotkeys.
        assert_disabled!(zcashlc_voting_generate_hotkey(0), null_mut());
        assert_disabled!(
            zcashlc_voting_hotkey_from_stored_secret(null(), 0, 0),
            null_mut()
        );
        assert_disabled!(zcashlc_voting_free_hotkey(null_mut()), ());

        // Process-wide proving runtime.
        assert_disabled!(zcashlc_voting_configure(null(), 0), -1);
        assert_disabled!(zcashlc_voting_warm_proving_caches(), -1);

        // The sidecar store.
        assert_disabled!(zcashlc_voting_db_open(null(), 0, 0), null_mut());
        assert_disabled!(zcashlc_voting_db_free(null_mut()), ());
        assert_disabled!(zcashlc_voting_set_wallet_id(null_mut(), null(), 0), -1);
        assert_disabled!(zcashlc_voting_list_rounds(null_mut()), null_mut());
        assert_disabled!(
            zcashlc_voting_round_plan(null_mut(), null(), 0, null(), 0),
            null_mut()
        );
        assert_disabled!(zcashlc_voting_pending_share_rounds(null_mut()), null_mut());
        assert_disabled!(zcashlc_voting_reset_vote_tree(null_mut(), null(), 0), -1);
        assert_disabled!(
            zcashlc_voting_reset_session_state(null_mut(), null(), 0),
            -1
        );
        assert_disabled!(
            zcashlc_voting_delete_round(null_mut(), null(), 0, false),
            -1
        );
        assert_disabled!(
            zcashlc_voting_delete_skipped_bundles(null_mut(), null(), 0, 0),
            -1
        );
        assert_disabled!(
            zcashlc_voting_retry_blocked_combined_cast(null_mut(), null(), 0, 0),
            -1
        );
        assert_disabled!(
            zcashlc_voting_clear_ballot_intents(null_mut(), null(), 0, null(), 0),
            -1
        );
        assert_disabled!(
            zcashlc_voting_get_keystone_signatures(null_mut(), null(), 0),
            null_mut()
        );
        assert_disabled!(zcashlc_voting_validate_round_id(null(), 0), false);

        // The per-round session.
        assert_disabled!(
            zcashlc_voting_session_open(null_mut(), null(), 0, null(), 0, null(), false, 0),
            null_mut()
        );
        assert_disabled!(zcashlc_voting_session_free(null_mut()), ());
        assert_disabled!(zcashlc_voting_session_plan(null_mut()), null_mut());
        assert_disabled!(
            zcashlc_voting_session_set_ballot_intents(null_mut(), null(), 0),
            null_mut()
        );
        assert_disabled!(zcashlc_voting_session_setup_bundles(null_mut()), null_mut());
        assert_disabled!(zcashlc_voting_session_eligibility(null_mut()), null_mut());
        assert_disabled!(
            zcashlc_voting_session_sync_vote_tree(null_mut(), null(), 0),
            -1
        );
        assert_disabled!(
            zcashlc_voting_session_precompute_pir(null_mut(), 0),
            null_mut()
        );
        assert_disabled!(
            zcashlc_voting_session_precompute_delegation_proof(null_mut(), 0, None, null_mut()),
            null_mut()
        );
        assert_disabled!(
            zcashlc_voting_session_keystone_signing_requests(null_mut(), null(), 0),
            null_mut()
        );
        assert_disabled!(
            zcashlc_voting_session_store_keystone_signatures(null_mut(), null(), 0),
            null_mut()
        );
        assert_disabled!(
            zcashlc_voting_session_run(
                null_mut(),
                null(),
                0,
                null(),
                0,
                null(),
                0,
                None,
                null_mut()
            ),
            null_mut()
        );
        assert_disabled!(
            zcashlc_voting_session_track_shares(null_mut(), null(), 0, null(), 0, None, null_mut()),
            null_mut()
        );
        assert_disabled!(zcashlc_voting_session_cancel(null_mut()), ());
        assert_disabled!(zcashlc_voting_session_set_epoch(null_mut(), 0), ());
        assert_disabled!(
            zcashlc_voting_session_update_host_configuration(null_mut(), null(), 0),
            -1
        );
    }
}
