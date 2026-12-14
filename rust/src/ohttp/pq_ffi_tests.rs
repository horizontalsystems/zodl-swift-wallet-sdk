//! The post-quantum entry points of the FFI as the Swift SDK calls them: the version 2 settings,
//! the key configuration URL and `Accept` of a version 2 network, the DNS version 2 manifest and
//! parts, the verification of a version 2 envelope and the suite pin of a hybrid key.

use std::ffi::CStr;
use std::os::raw::c_char;
use std::path::PathBuf;

use super::*;
use crate::ohttp_config::{example, install_for_test, lock_installed_networks};
use crate::ohttp_envelope_bench::{ED25519_KEY, ENVELOPE, NOW, SLH_DSA_KEY};

const IOS: u32 = 2;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ohttp-pq-ffi-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Takes a string the FFI returned (null: `None`).
fn take(ptr: *mut c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_owned();
    unsafe { crate::zcashlc_string_free(ptr) };
    Some(s)
}

/// The testnet version 2 settings of the synthetic envelope's key pair, as the C caller lays
/// them out.
struct Settings {
    ed: String,
    pq: String,
    floor: String,
    relay: String,
    min: u64,
}

impl Settings {
    fn synthetic() -> Self {
        Self {
            ed: ED25519_KEY.to_owned(),
            pq: SLH_DSA_KEY.to_owned(),
            floor: "pq1".to_owned(),
            relay: String::new(),
            min: 1,
        }
    }

    fn ffi(&self) -> FfiOhttpEnvelopeV2Config {
        FfiOhttpEnvelopeV2Config {
            signing_pubkey_v2_ed25519: self.ed.as_ptr(),
            signing_pubkey_v2_ed25519_len: self.ed.len(),
            signing_pubkey_pq: self.pq.as_ptr(),
            signing_pubkey_pq_len: self.pq.len(),
            signing_pubkey_v2_ed25519_next: std::ptr::null(),
            signing_pubkey_v2_ed25519_next_len: 0,
            signing_pubkey_pq_next: std::ptr::null(),
            signing_pubkey_pq_next_len: 0,
            min_signing_generation: self.min,
            pq_floor: self.floor.as_ptr(),
            pq_floor_len: self.floor.len(),
            relay_weights_pubkey_pq: self.relay.as_ptr(),
            relay_weights_pubkey_pq_len: self.relay.len(),
        }
    }
}

fn configure(dir: Option<&PathBuf>, testnet: Option<&Settings>) -> bool {
    let dir = dir.map(|d| d.to_str().unwrap().to_owned());
    let testnet = testnet.map(Settings::ffi);
    crate::zcashlc_clear_last_error();
    unsafe {
        zcashlc_ohttp_configure_envelope_v2(
            dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
            dir.as_ref().map_or(0, |d| d.len()),
            std::ptr::null(),
            testnet
                .as_ref()
                .map_or(std::ptr::null(), std::ptr::from_ref),
        )
    }
}

fn reset() {
    assert!(configure(None, None));
}

#[test]
fn a_version_2_network_fetches_the_version_2_envelope_and_accepts_it() {
    crate::ohttp_weights_v2::tests::isolated(
        "ohttp::pq_ffi_tests::a_version_2_network_fetches_the_version_2_envelope_and_accepts_it",
        a_version_2_network_fetches_the_version_2_envelope_and_accepts_it_in_isolation,
    );
}

fn a_version_2_network_fetches_the_version_2_envelope_and_accepts_it_in_isolation() {
    let _guard = lock_installed_networks();
    install_for_test(example::networks());
    let host = example::TESTNET.gateway_host;
    let relay = example::TESTNET.relay_url;
    let url = || {
        take(unsafe {
            zcashlc_ohttp_key_config_url(
                IOS,
                host.as_ptr(),
                host.len(),
                relay.as_ptr(),
                relay.len(),
            )
        })
        .unwrap()
    };
    let accept = || take(unsafe { zcashlc_ohttp_key_fetch_accept(host.as_ptr(), host.len()) });
    // Version 1 by default.
    reset();
    assert!(!url().ends_with("/v2"));
    assert_eq!(accept(), None);
    // Version 2 keys without a directory are refused; nothing changes.
    assert!(!configure(None, Some(&Settings::synthetic())));
    assert!(!url().ends_with("/v2"));
    // With the directory: the version 2 path and media type.
    let dir = temp_dir("v2");
    assert!(configure(Some(&dir), Some(&Settings::synthetic())));
    assert!(url().ends_with("/ohttp-configs/signed/v2"), "{}", url());
    assert_eq!(
        accept().as_deref(),
        Some(zodl_ohttp_client::ENVELOPE_V2_MEDIA_TYPE)
    );
    // The synthetic envelope opens through the FFI: the hybrid key, testnet.
    let key = unsafe {
        zcashlc_ohttp_verify_key_config(
            IOS,
            host.as_ptr(),
            host.len(),
            ENVELOPE.as_ptr(),
            ENVELOPE.len(),
            NOW,
        )
    };
    assert!(!key.is_null(), "the synthetic envelope is accepted");
    let k = unsafe { &*key };
    assert_eq!((k.suite, k.network), (0x0051, 1));
    // A signed version 1 envelope is refused for that network.
    let v1 = unsafe {
        zcashlc_ohttp_verify_key_config(
            IOS,
            host.as_ptr(),
            host.len(),
            br#"{"v":1}"#.as_ptr(),
            7,
            NOW,
        )
    };
    assert!(v1.is_null());
    // The hybrid key is pinned: a call pinned to the classic suite is refused, the hybrid pin
    // and no pin seal under the hybrid suite.
    let seal = |pinned: u16| unsafe {
        zcashlc_ohttp_encapsulate(
            IOS,
            k.key,
            k.key_len,
            b"POST".as_ptr(),
            4,
            b"https".as_ptr(),
            5,
            host.as_ptr(),
            host.len(),
            b"/".as_ptr(),
            1,
            std::ptr::null(),
            0,
            b"x".as_ptr(),
            1,
            pinned,
            u8::MAX,
        )
    };
    assert!(seal(0x0020).is_null());
    for pinned in [0, 0x0051] {
        let sealed = seal(pinned);
        assert!(!sealed.is_null());
        assert_eq!(unsafe { (*sealed).suite }, 0x0051);
        unsafe { zcashlc_free_ohttp_sealed(sealed) };
    }
    unsafe { zcashlc_free_ohttp_key(key) };
    reset();
}

#[test]
fn partial_or_out_of_range_settings_are_refused_and_change_nothing() {
    crate::ohttp_weights_v2::tests::isolated(
        "ohttp::pq_ffi_tests::partial_or_out_of_range_settings_are_refused_and_change_nothing",
        partial_or_out_of_range_settings_are_refused_and_change_nothing_in_isolation,
    );
}

fn partial_or_out_of_range_settings_are_refused_and_change_nothing_in_isolation() {
    let _guard = lock_installed_networks();
    install_for_test(example::networks());
    reset();
    let dir = temp_dir("partial");
    let mut above = Settings::synthetic();
    above.min = 2;
    assert!(!configure(Some(&dir), Some(&above)));
    let mut floor_alone = Settings::synthetic();
    floor_alone.ed.clear();
    floor_alone.pq.clear();
    floor_alone.min = 0;
    assert!(!configure(Some(&dir), Some(&floor_alone)));
    let mut generation_alone = Settings::synthetic();
    generation_alone.ed.clear();
    generation_alone.pq.clear();
    generation_alone.floor.clear();
    assert!(!configure(Some(&dir), Some(&generation_alone)));
    assert!(!configure(
        Some(&PathBuf::from("relative")),
        Some(&Settings::synthetic())
    ));
    // The floor in either case, and a malformed relay weights key is no error.
    let mut upper = Settings::synthetic();
    upper.floor = " PQ1 ".to_owned();
    upper.relay = "ml-dsa-87:1:00".to_owned();
    assert!(configure(Some(&dir), Some(&upper)));
    reset();
}

#[test]
fn the_dns_version_2_parts_are_named_and_assembled_through_the_ffi() {
    crate::ohttp_weights_v2::tests::isolated(
        "ohttp::pq_ffi_tests::the_dns_version_2_parts_are_named_and_assembled_through_the_ffi",
        the_dns_version_2_parts_are_named_and_assembled_through_the_ffi_in_isolation,
    );
}

fn the_dns_version_2_parts_are_named_and_assembled_through_the_ffi_in_isolation() {
    use base64::Engine as _;
    use sha2::Digest as _;
    let _guard = lock_installed_networks();
    install_for_test(example::networks());
    let dir = temp_dir("dns");
    assert!(configure(Some(&dir), Some(&Settings::synthetic())));
    let host = example::TESTNET.gateway_host;
    assert!(unsafe { zcashlc_ohttp_dns_v2_required(host.as_ptr(), host.len()) });
    let name = example::TESTNET.keys_dns_name;
    // The envelope published as the gateway does: base64, parts of at most 3,900 characters.
    let text = base64::engine::general_purpose::STANDARD.encode(ENVELOPE);
    let g = hex::encode(sha2::Sha256::digest(text.as_bytes()));
    let chunks: Vec<&str> = text
        .as_bytes()
        .chunks(3900)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    let n = chunks.len();
    let answer = |record: &str, value: &str| -> Vec<u8> {
        let data: Vec<String> = value
            .as_bytes()
            .chunks(255)
            .map(|c| format!("\"{}\"", std::str::from_utf8(c).unwrap()))
            .collect();
        serde_json::json!({"Status": 0, "Answer": [{"name": format!("{record}."), "type": 16, "data": data.join(" ")}]})
            .to_string()
            .into_bytes()
    };
    let manifest = answer(
        &format!("pq.{name}"),
        &format!("v=2;g={g};n={n};l={}", text.len()),
    );
    let manifest_url =
        take(unsafe { zcashlc_ohttp_doh_v2_manifest_url(0, host.as_ptr(), host.len()) }).unwrap();
    assert!(
        manifest_url.contains(&format!("name=pq.{name}")),
        "{manifest_url}"
    );
    let part_urls = take(unsafe {
        zcashlc_ohttp_doh_v2_part_urls(
            0,
            host.as_ptr(),
            host.len(),
            manifest.as_ptr(),
            manifest.len(),
        )
    })
    .unwrap();
    let part_urls: Vec<&str> = part_urls.split('\n').collect();
    assert_eq!(part_urls.len(), n);
    let bodies: Vec<Vec<u8>> = (0..n)
        .map(|i| {
            answer(
                &format!("p{i}.{}.{name}", &g[..32]),
                &format!("{i}/{n}:{}", chunks[i]),
            )
        })
        .collect();
    let lens: Vec<usize> = bodies.iter().map(Vec::len).collect();
    let all = bodies.concat();
    let mut len = 0usize;
    let assembled = unsafe {
        zcashlc_ohttp_doh_v2_assemble(
            host.as_ptr(),
            host.len(),
            manifest.as_ptr(),
            manifest.len(),
            all.as_ptr(),
            all.len(),
            lens.as_ptr(),
            lens.len(),
            &mut len,
        )
    };
    assert!(!assembled.is_null());
    assert_eq!(
        unsafe { std::slice::from_raw_parts(assembled, len) },
        ENVELOPE
    );
    unsafe { zcashlc_ohttp_free_bytes(assembled, len) };
    // A null length output is refused, not written through.
    let refused = unsafe {
        zcashlc_ohttp_doh_v2_assemble(
            host.as_ptr(),
            host.len(),
            manifest.as_ptr(),
            manifest.len(),
            all.as_ptr(),
            all.len(),
            lens.as_ptr(),
            lens.len(),
            std::ptr::null_mut(),
        )
    };
    assert!(refused.is_null());
    reset();
}

#[test]
fn the_benchmarks_follow_the_build() {
    let mut out = [0u64; 16];
    let ran = unsafe { zcashlc_ohttp_seal_benchmark(2, out.as_mut_ptr()) };
    assert_eq!(ran, cfg!(feature = "device-benchmarks"));
    let stats = zcashlc_ohttp_sender_pool_stats();
    let _ = stats.ready;
}

/// The thread's last error.
fn last_error() -> String {
    let len = crate::zcashlc_last_error_length();
    assert!(len > 0, "a last error is set");
    let mut error = vec![0u8; len as usize];
    let copied =
        unsafe { crate::zcashlc_error_message_utf8(error.as_mut_ptr().cast::<c_char>(), len) };
    assert_eq!(copied, len);
    unsafe { CStr::from_ptr(error.as_ptr().cast::<c_char>()) }
        .to_str()
        .unwrap()
        .to_owned()
}

/// The address of `network`'s verifier, as the engine recorder keeps it.
fn verifier_address(network: Network) -> usize {
    std::sync::Arc::as_ptr(&ohttp_pq::envelope_v2(network).expect("version 2 is on")) as usize
}

#[test]
fn the_engine_gets_the_accepted_verifier_and_the_network_settings_stay_fixed() {
    crate::ohttp_weights_v2::tests::isolated(
        "ohttp::pq_ffi_tests::the_engine_gets_the_accepted_verifier_and_the_network_settings_stay_fixed",
        the_engine_gets_the_accepted_verifier_and_the_network_settings_stay_fixed_in_isolation,
    );
}

fn the_engine_gets_the_accepted_verifier_and_the_network_settings_stay_fixed_in_isolation() {
    use crate::ohttp_engine::tests::{installs, keep_installations};
    let _guard = lock_installed_networks();
    install_for_test(example::networks());
    keep_installations();
    let dir = temp_dir("engine-hand-off");
    assert!(configure(Some(&dir), Some(&Settings::synthetic())));
    // Nothing reaches the engine before the commit (the app's networks may still be refused), not
    // even through an engine use meanwhile, and until then the settings can still be taken back.
    assert!(
        ohttp_pq::hand_off_to_engine(
            crate::ohttp_engine::engine(),
            ohttp_pq::HandOff::AcceptedOnly
        )
        .is_ok()
    );
    assert!(installs().is_empty());
    assert!(configure(None, None));
    assert!(zcashlc_ohttp_envelope_v2_hand_off());
    assert!(installs().is_empty());
    // The library's own verifier is the one the engine gets.
    assert!(configure(Some(&dir), Some(&Settings::synthetic())));
    assert!(zcashlc_ohttp_envelope_v2_hand_off());
    let first = verifier_address(Network::Testnet);
    assert_eq!(installs(), vec![(Network::Testnet, first)]);
    // The same settings keep the verifier: nothing is handed again.
    assert!(configure(Some(&dir), Some(&Settings::synthetic())));
    assert!(zcashlc_ohttp_envelope_v2_hand_off());
    assert_eq!(installs().len(), 1);
    // Once the engine has the network's verifier, other settings for it are refused.
    let mut classic_floor = Settings::synthetic();
    classic_floor.floor.clear();
    assert!(!configure(Some(&dir), Some(&classic_floor)));
    assert!(last_error().contains("signing_pubkey_v2_ed25519"));
    assert_eq!(verifier_address(Network::Testnet), first);
    // Removing the keys, or the whole configuration, is refused too; nothing changes.
    assert!(!configure(None, None));
    assert!(last_error().contains("signing_pubkey_v2_ed25519"));
    assert!(!configure(Some(&dir), None));
    assert_eq!(verifier_address(Network::Testnet), first);
    assert_eq!(
        ohttp_pq::envelope_v2_state_status(Network::Testnet, NOW),
        ohttp_pq::StateStatus::Readable
    );
    assert!(zcashlc_ohttp_envelope_v2_hand_off());
    assert_eq!(installs().len(), 1);
}

#[test]
fn the_engine_accepts_the_verifier_the_library_hands_it() {
    crate::ohttp_weights_v2::tests::isolated(
        "ohttp::pq_ffi_tests::the_engine_accepts_the_verifier_the_library_hands_it",
        the_engine_accepts_the_verifier_the_library_hands_it_in_isolation,
    );
}

fn the_engine_accepts_the_verifier_the_library_hands_it_in_isolation() {
    use crate::ohttp_engine::{EngineEnvelopeV2 as _, Slipstream};
    use zodl_ohttp_client::CompiledFloors;
    let _guard = lock_installed_networks();
    install_for_test(example::networks());
    let dir = temp_dir("engine-real");
    assert!(configure(Some(&dir), Some(&Settings::synthetic())));
    let verifier = ohttp_pq::envelope_v2(Network::Testnet).unwrap();
    // The synthetic settings' floor and minimum signing generation.
    let floors = CompiledFloors::new(PqFloor::Pq1, 1);
    // The real engine of this (separate) process, with the floors the settings were built with.
    assert!(!Slipstream.is_installed(Network::Testnet));
    assert!(
        Slipstream
            .install(Network::Mainnet, std::sync::Arc::clone(&verifier), floors)
            .is_err()
    );
    assert!(
        Slipstream
            .install(
                Network::Testnet,
                std::sync::Arc::clone(&verifier),
                CompiledFloors::new(PqFloor::Pq1, 0)
            )
            .is_err()
    );
    assert!(!Slipstream.is_installed(Network::Testnet));
    Slipstream
        .install(Network::Testnet, verifier, floors)
        .expect("the engine accepts the library's verifier");
    assert!(Slipstream.is_installed(Network::Testnet));
    assert!(!Slipstream.is_installed(Network::Mainnet));
}

#[test]
fn a_state_that_cannot_be_read_is_reported_and_repaired_by_a_reset() {
    crate::ohttp_weights_v2::tests::isolated(
        "ohttp::pq_ffi_tests::a_state_that_cannot_be_read_is_reported_and_repaired_by_a_reset",
        a_state_that_cannot_be_read_is_reported_and_repaired_by_a_reset_in_isolation,
    );
}

fn a_state_that_cannot_be_read_is_reported_and_repaired_by_a_reset_in_isolation() {
    use crate::ohttp_engine::tests::installs;
    let _guard = lock_installed_networks();
    install_for_test(example::networks());
    let dir = temp_dir("state-reset");
    // Off: nothing to report, nothing to reset.
    assert_eq!(
        zcashlc_ohttp_envelope_v2_state_status(true),
        ohttp_pq::ENVELOPE_V2_STATE_OFF
    );
    assert!(!zcashlc_ohttp_envelope_v2_state_reset(true));
    assert!(configure(Some(&dir), Some(&Settings::synthetic())));
    assert!(zcashlc_ohttp_envelope_v2_hand_off());
    assert_eq!(
        zcashlc_ohttp_envelope_v2_state_status(false),
        ohttp_pq::ENVELOPE_V2_STATE_OFF
    );
    // Nothing stored yet: the release's floors apply alone, which reads.
    assert_eq!(
        zcashlc_ohttp_envelope_v2_state_status(true),
        ohttp_pq::ENVELOPE_V2_STATE_READABLE
    );
    crate::zcashlc_clear_last_error();
    assert!(!zcashlc_ohttp_envelope_v2_state_reset(true));
    assert!(last_error().contains("anti-rollback state"));
    // A damaged state is reported, and the envelope is refused as the state's failure.
    let path = ohttp_pq::rollback_state_path(&dir, Network::Testnet);
    std::fs::write(&path, b"not a state").unwrap();
    assert_eq!(
        zcashlc_ohttp_envelope_v2_state_status(true),
        ohttp_pq::ENVELOPE_V2_STATE_UNREADABLE
    );
    let verifier = ohttp_pq::envelope_v2(Network::Testnet).unwrap();
    let failure = ohttp_pq::StateFailure::default();
    let refused = ohttp_pq::accept_envelope_v2(
        &verifier,
        &failure,
        ENVELOPE,
        NOW,
        &zodl_ohttp_client::KeySelection::LIBRARY,
        None,
    );
    assert!(matches!(refused, Err(ohttp_pq::AcceptError::State(_))));
    // The reset removes it, hands the verifier to the engine again, and the envelope is accepted.
    let handed = installs().len();
    assert!(zcashlc_ohttp_envelope_v2_state_reset(true));
    assert!(!path.exists());
    assert_eq!(installs().len(), handed + 1);
    assert_eq!(
        installs().last().unwrap().1,
        verifier_address(Network::Testnet)
    );
    assert_eq!(
        zcashlc_ohttp_envelope_v2_state_status(true),
        ohttp_pq::ENVELOPE_V2_STATE_READABLE
    );
    let key = ohttp_pq::accept_envelope_v2(
        &verifier,
        &failure,
        ENVELOPE,
        NOW,
        &zodl_ohttp_client::KeySelection::LIBRARY,
        None,
    )
    .expect("accepted once the state is reset");
    assert_eq!(key.floor, PqFloor::Pq1);
    assert!(path.exists());
    // A state that reads is never reset.
    assert!(!zcashlc_ohttp_envelope_v2_state_reset(true));
    assert!(path.exists());
    // A storage that fails is reported as such and not reset: removing it would repair nothing.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(
        zcashlc_ohttp_envelope_v2_state_status(true),
        ohttp_pq::ENVELOPE_V2_STATE_STORAGE_FAILING
    );
    assert!(!zcashlc_ohttp_envelope_v2_state_reset(true));
    assert!(path.is_dir());
    std::fs::remove_dir(&path).unwrap();
    reset();
}

/// The engine's statistics exist only in an `ohttp-trace` build. (The engine's `clear` is
/// covered by the engine's own tests; the pool only fills from an engine key load, which needs a
/// gateway.)
#[test]
fn the_engine_seal_stats_follow_the_build() {
    crate::ohttp_weights_v2::tests::isolated(
        "ohttp::pq_ffi_tests::the_engine_seal_stats_follow_the_build",
        the_engine_seal_stats_follow_the_build_in_isolation,
    );
}

fn the_engine_seal_stats_follow_the_build_in_isolation() {
    zcashlc_ohttp_sender_pool_clear();
    zcashlc_slipstream_ohttp_seal_stats_reset();
    let json = take(zcashlc_slipstream_ohttp_seal_stats_json());
    assert_eq!(json.is_some(), cfg!(feature = "ohttp-trace"));
    if let Some(json) = json {
        assert!(json.starts_with('{') && json.contains("\"hybrid_seals\":0"));
    }
}
