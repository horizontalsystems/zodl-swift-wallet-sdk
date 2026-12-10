//! Shared fixtures for the voting unit tests.

use zip32::AccountId;

// The wallet fixtures live in the crate-level module because other tests use them too; the voting
// tests reach them through this re-export.
pub(crate) use crate::test_support::{
    SYNTHETIC_SNAPSHOT_HEIGHT, synthetic_tree_state, temp_wallet_db, temp_wallet_db_with_account,
};

/// A 64-character lowercase hex round id carrying `tag` in its first byte.
///
/// The remaining 31 bytes are zero, so the little-endian value is `tag` itself: a
/// canonical Pallas base-field encoding, which is what
/// [`zcash_voting::types::validate_vote_round_id_hex`] requires of every round id.
/// One `tag` per test keeps rounds distinct within a shared store.
pub(crate) fn hex_round_id(tag: u8) -> String {
    let mut bytes = [0u8; 32];
    bytes[0] = tag;
    hex::encode(bytes)
}

/// Round parameters that pass `validate_round_params` without naming a real round.
///
/// The three 32-byte commitments are constant filler: nothing below the store
/// layer reads them, and no test here proves or delegates, so distinct-looking
/// bytes are enough to tell the fields apart in a failure dump.
pub(crate) fn synthetic_round_params(
    tag: u8,
    snapshot_height: u64,
) -> zcash_voting::VotingRoundParams {
    zcash_voting::VotingRoundParams {
        vote_round_id: hex_round_id(tag),
        snapshot_height,
        ea_pk: vec![7u8; 32],
        nc_root: vec![8u8; 32],
        nullifier_imt_root: vec![9u8; 32],
    }
}

/// A Keystone signing request whose every field is filler.
///
/// Nothing below the signature pairing reads the PCZT bytes or the memo, so a
/// test that cares about one field states that field and leaves the rest here.
/// The `rk` and `pczt_sighash` are *not* real RedPallas material — use
/// [`keystone_request_signed_under`] when they have to be.
pub(crate) fn synthetic_keystone_request() -> zcash_voting::delegate::KeystoneSigningRequest {
    zcash_voting::delegate::KeystoneSigningRequest {
        pczt_bytes: vec![1, 2, 3],
        redacted_pczt_bytes: vec![4, 5, 6],
        pczt_sighash: vec![7u8; 32],
        rk: vec![8u8; 32],
        action_index: 0,
        display_memo: "round".to_string(),
        eligible_weight_zatoshi: 10,
        delegated_weight_zatoshi: 10,
        bundle_count: 1,
        bundle_index: 0,
    }
}

/// A fresh randomizer, drawn the way the crate draws one per bundle.
pub(crate) fn random_alpha() -> pasta_curves::pallas::Scalar {
    <pasta_curves::pallas::Scalar as ff::Field>::random(&mut crate::system_rng())
}

/// A Keystone request carrying real RedPallas material, with the signature a
/// device that signed exactly that request would send back.
///
/// The `rk` is the fixture seed's account SpendAuth key randomized by `alpha`,
/// which is the key the crate puts on a bundle row, and the signature is over
/// `sighash` alone — the raw 32 bytes, no prefix and no personalization, which
/// is how both the crate's own verifier and the software signer treat it. So a
/// test built from these holds against the real primitive rather than against
/// a stand-in for it.
pub(crate) fn keystone_request_signed_under(
    alpha: &pasta_curves::pallas::Scalar,
    sighash: [u8; 32],
) -> (zcash_voting::delegate::KeystoneSigningRequest, [u8; 64]) {
    let usk = crate::voting::helpers::usk_from_seed(
        crate::NETWORK_ID_TESTNET,
        &[1u8; 32],
        AccountId::ZERO,
    )
    .expect("unified spending key");
    let randomized = orchard::keys::SpendAuthorizingKey::from(
        usk.orchard().expect("seed-derived key includes Orchard"),
    )
    .randomize(alpha);
    let rk = <[u8; 32]>::from(&orchard::primitives::redpallas::VerificationKey::from(
        &randomized,
    ));
    let sig = <[u8; 64]>::from(&randomized.sign(crate::system_rng(), &sighash));

    let mut request = synthetic_keystone_request();
    request.pczt_sighash = sighash.to_vec();
    request.rk = rk.to_vec();
    (request, sig)
}

/// [`keystone_request_signed_under`] with a randomizer nobody else holds, for
/// the cases where all that matters is that the key is a different one.
pub(crate) fn keystone_request_signed(
    sighash: [u8; 32],
) -> (zcash_voting::delegate::KeystoneSigningRequest, [u8; 64]) {
    keystone_request_signed_under(&random_alpha(), sighash)
}

/// An empty in-memory voting store already scoped to `wallet_id`.
///
/// Each call opens its own `:memory:` database, so tests running in parallel
/// share no rows even when they use the same wallet id.
pub(crate) fn open_memory_store(
    network_id: u32,
    wallet_id: &str,
) -> crate::voting::store::VotingDatabaseHandle {
    let handle = crate::voting::store::VotingDatabaseHandle::open(":memory:", network_id)
        .expect("open in-memory voting store");
    handle.set_wallet_id(wallet_id).expect("set wallet id");
    handle
}

/// [`open_memory_store`] as the raw handle the store FFI takes.
///
/// The caller owns the allocation and must release it with
/// `zcashlc_voting_db_free`.
pub(crate) fn open_memory_store_ptr(
    network_id: u32,
    wallet_id: &str,
) -> *mut crate::voting::store::VotingDatabaseHandle {
    Box::into_raw(Box::new(open_memory_store(network_id, wallet_id)))
}

/// Read a `BoxedSlice` an FFI entry point returned as a UTF-8 string.
///
/// # Safety
///
/// `ptr` must be a non-null `BoxedSlice` that an FFI call returned and that has
/// not been freed; the caller still owns it and must free it afterwards.
pub(crate) unsafe fn boxed_slice_to_string(ptr: *mut crate::ffi::BoxedSlice) -> String {
    assert!(!ptr.is_null(), "boxed slice is null");
    String::from_utf8(unsafe { (*ptr).as_slice() }.to_vec()).expect("boxed slice is UTF-8")
}

/// Take the last FFI error recorded on this thread, as its `Display` text.
///
/// Every voting FFI failure puts `VotingErrorView` JSON there, so callers
/// deserialize the returned string rather than matching on message text.
/// Panics when the slot is empty, which means the call under test reported
/// failure without recording why.
pub(crate) fn last_error_string() -> String {
    ffi_helpers::error_handling::take_last_error()
        .expect("an error in the last-error slot")
        .to_string()
}

/// Endpoint every synthetic fixture points its chain, helper, tree and PIR
/// fleets at.
///
/// Port 9 is the discard port: nothing listens, and a connection to loopback
/// there is refused immediately rather than hanging. Session construction
/// dials nothing, so these are never contacted; the value exists so a test
/// that accidentally performs I/O fails fast instead of reaching a real host.
pub(crate) const UNROUTABLE_ENDPOINT: &str = "http://127.0.0.1:9/";

/// Session inputs for `account_uuid` in the wallet at `wallet_db_path`.
///
/// `tag` picks the round id, as everywhere else in these fixtures, so tests
/// sharing a store keep distinct rounds. Every endpoint is
/// [`UNROUTABLE_ENDPOINT`]: opening a session must not reach the network.
pub(super) fn synthetic_session_inputs(
    tag: u8,
    wallet_db_path: &str,
    account_uuid: &str,
) -> crate::voting::wire::SessionInputsDto {
    // Derived from the shared round-params fixture rather than restated, so
    // the filler commitments stay identical across the store and session tests.
    let params = synthetic_round_params(tag, SYNTHETIC_SNAPSHOT_HEIGHT);
    crate::voting::wire::SessionInputsDto {
        account_uuid: account_uuid.to_string(),
        wallet_db_path: wallet_db_path.to_string(),
        round_params: crate::voting::wire::RoundParamsDto {
            vote_round_id: params.vote_round_id,
            snapshot_height: params.snapshot_height,
            ea_pk: params.ea_pk,
            nc_root: params.nc_root,
            nullifier_imt_root: params.nullifier_imt_root,
        },
        round_name: format!("synthetic round {tag}"),
        anchor_tree_state: synthetic_tree_state(SYNTHETIC_SNAPSHOT_HEIGHT),
        chain_endpoints: vec![UNROUTABLE_ENDPOINT.to_string()],
        vote_tree_node_urls: vec![UNROUTABLE_ENDPOINT.to_string()],
        helper_urls: vec![UNROUTABLE_ENDPOINT.to_string()],
        pir_endpoints: vec![UNROUTABLE_ENDPOINT.to_string()],
        // The production layout `zcash_voting` compiles against
        // (`pir_types::COMPILED_PIR_LAYOUT`). Not decorative: `PirFleet::new`
        // validates the layout against YPIR's minima — Tier 1 needs at least
        // 2048 rows (`2^tier0_layers`) and 28_672 item bits
        // (`2^tier1_layers * 768`) — so a made-up shape fails at session open.
        pir_layout: crate::voting::wire::PirLayoutDto {
            pir_depth: 19,
            tier0_layers: 12,
            tier1_layers: 7,
            poly_len: 4096,
        },
        ceremony_start_seconds: Some(1_000),
        vote_end_time_seconds: Some(2_000_000_000),
    }
}

/// A binding whose roster is proposals `1..=roster_len`, three options each.
///
/// `zcash_voting` refuses an empty roster, a repeated proposal id and an
/// option count outside its supported range, so the ids start at 1 and the
/// option count is a plain multi-option ballot.
pub(super) fn synthetic_binding(
    roster_len: usize,
    hotkey_secret: Option<Vec<u8>>,
) -> crate::voting::wire::SessionBindingDto {
    crate::voting::wire::SessionBindingDto {
        roster: (1..=roster_len)
            .map(|proposal_id| crate::voting::wire::RosterEntryDto {
                proposal_id: proposal_id as u32,
                num_options: 3,
            })
            .collect(),
        hotkey_secret,
    }
}
