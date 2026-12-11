//! Version 2 relay weights through the SDK's own wiring: the key from the post-quantum settings,
//! the state file in the state directory, the object of a policy version 2 envelope, the relay
//! choice and the relay check of the FFI. The crate's state is process-wide and keyed by the keys
//! and the relay list, so every test has relays of its own.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer as _, SigningKey};
use ml_dsa::{ExpandedSigningKey, MlDsa87, Seed};
use sha2::{Digest as _, Sha256};
use zodl_ohttp_client::{
    KeySelection, Network, OhttpConfig, OhttpConfigParams, OhttpNetworks, PqFloor,
    RELAY_WEIGHTS_V2_ALG_ED25519, RELAY_WEIGHTS_V2_ALG_ML_DSA_87, RELAY_WEIGHTS_V2_CONTEXT,
    RELAY_WEIGHTS_V2_MAGIC, RelayWeightsV2Refused, relay_set_v2,
};

use super::*;
use crate::ohttp_config::{example, install_for_test, installed_networks, lock_installed_networks};
use crate::ohttp_pq::{EnvelopeV2Values, configure_envelope_v2};

/// The seeds of the test relay weights keys (Ed25519 and ML-DSA-87).
const WEIGHTS_ED_SEED: u8 = 0x61;
const WEIGHTS_ML_SEED: u8 = 0x62;
/// The variable that makes a test run as the restarted process of another one.
const CHILD_STATE_FILE: &str = "OHTTP_WEIGHTS_V2_CHILD_STATE_FILE";

/// The variable that names the one test a process runs on its own ([`isolated`]).
const ISOLATED_TEST: &str = "OHTTP_ISOLATED_TEST";

/// Runs `body` in a process of its own: this test binary started again for the one test
/// `path`. For the tests that change the process-wide post-quantum settings (the version 2
/// envelope, version 2 relay weights), which every other test of the process would otherwise
/// see while they are in force.
pub(crate) fn isolated(path: &str, body: fn()) {
    if std::env::var(ISOLATED_TEST).as_deref() == Ok(path) {
        return body();
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([path, "--exact", "--test-threads=1", "--nocapture"])
        .env(ISOLATED_TEST, path)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && text.contains("1 passed"),
        "{path} failed in its own process:\n{text}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ohttp-weights-v2-{}-{name}-{}",
        std::process::id(),
        now()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn ml_key() -> ExpandedSigningKey<MlDsa87> {
    ExpandedSigningKey::<MlDsa87>::from_seed(&Seed::from([WEIGHTS_ML_SEED; 32]))
}

fn weights_ed_hex() -> String {
    hex::encode(
        SigningKey::from_bytes(&[WEIGHTS_ED_SEED; 32])
            .verifying_key()
            .to_bytes(),
    )
}

/// The configured form of the test ML-DSA-87 key, generation 1.
fn pq_key_text() -> String {
    format!(
        "ml-dsa-87:1:{}",
        hex::encode(ml_key().verifying_key().encode())
    )
}

/// The testnet example configuration with `relays` and the test Ed25519 relay weights key.
fn testnet_config(relays: &str) -> OhttpConfig {
    OhttpConfig::new(OhttpConfigParams {
        relay_url: relays,
        ..example::TESTNET
    })
    .unwrap()
    .with_relay_weights_key(&weights_ed_hex())
    .unwrap()
}

fn testnet_only(config: OhttpConfig) -> OhttpNetworks {
    OhttpNetworks::new(None, Some(config)).unwrap()
}

/// A version 2 relay weights object for `config`'s relays (testnet, key generation 1) with
/// `weights` and `exclude`, signed at `seq` with the test keys, valid a week from `seq - 300`.
fn object(config: &OhttpConfig, seq: u64, weights: &[u8], exclude: &[u8]) -> Vec<u8> {
    let urls: Vec<&str> = config.relays().iter().map(|r| r.url()).collect();
    let mut t = RELAY_WEIGHTS_V2_MAGIC.to_vec();
    t.push(2);
    t.push(7);
    t.extend_from_slice(b"testnet");
    for x in [1u64, seq, seq - 300, seq - 300 + 7 * 86_400] {
        t.extend_from_slice(&x.to_be_bytes());
    }
    t.extend_from_slice(&relay_set_v2(urls).unwrap());
    t.push(weights.len() as u8);
    t.extend_from_slice(weights);
    t.extend_from_slice(exclude);
    let mut message = RELAY_WEIGHTS_V2_CONTEXT.to_vec();
    message.push(0);
    message.extend_from_slice(&t);
    let ed = SigningKey::from_bytes(&[WEIGHTS_ED_SEED; 32]);
    let ml = ml_key();
    let mut out = t.clone();
    out.push(RELAY_WEIGHTS_V2_ALG_ED25519);
    out.extend_from_slice(&Sha256::digest(ed.verifying_key().as_bytes()));
    out.extend_from_slice(&ed.sign(&message).to_bytes());
    out.push(RELAY_WEIGHTS_V2_ALG_ML_DSA_87);
    out.extend_from_slice(&Sha256::digest(ml.verifying_key().encode()));
    out.extend_from_slice(
        &ml.sign_deterministic(&t, RELAY_WEIGHTS_V2_CONTEXT)
            .unwrap()
            .encode(),
    );
    out
}

/// Turns version 2 relay weights on for testnet with the test key and `dir`, installs `base`.
fn turn_on(base: OhttpNetworks, dir: &Path) {
    set_settings(
        None,
        Some(WeightsV2Setting {
            key: PqWeightsKey::parse(&pq_key_text()).unwrap(),
            dir: dir.to_path_buf(),
        }),
    );
    install_for_test(base);
}

fn turn_off() {
    set_settings(None, None);
    configure_envelope_v2(
        &crate::ohttp_state_files::SystemStateFiles,
        None,
        None,
        None,
    )
    .unwrap();
}

fn installed_testnet() -> OhttpConfig {
    installed_networks().get(Network::Testnet).unwrap().clone()
}

fn permitted(relay: &str) -> bool {
    let host = example::TESTNET.gateway_host;
    unsafe {
        crate::ohttp::zcashlc_ohttp_relay_permitted(
            host.as_ptr(),
            host.len(),
            relay.as_ptr(),
            relay.len(),
        )
    }
}

#[test]
fn the_key_is_read_trimmed_in_either_case_and_checked() {
    let text = pq_key_text();
    let key = PqWeightsKey::parse(&format!("  {}\n", text.to_ascii_uppercase())).unwrap();
    assert_eq!(key.text(), text);
    assert_eq!(key.generation, 1);
    for bad in [
        String::new(),
        "ml-dsa-87".to_owned(),
        text.replace("ml-dsa-87", "ml-dsa-65"),
        text.replace(":1:", ":01:"),
        text.replace(":1:", ":0:"),
        text[..text.len() - 2].to_owned(),
        text.replace(&text[13..15], "zz"),
    ] {
        assert!(
            PqWeightsKey::parse(&bad).is_err(),
            "{}",
            &bad[..bad.len().min(16)]
        );
    }
}

#[test]
fn a_v2_object_sets_the_shares_and_its_excluded_relay_is_never_used() {
    isolated(
        "ohttp_weights_v2::tests::a_v2_object_sets_the_shares_and_its_excluded_relay_is_never_used",
        a_v2_object_sets_the_shares_and_its_excluded_relay_is_never_used_in_isolation,
    );
}

fn a_v2_object_sets_the_shares_and_its_excluded_relay_is_never_used_in_isolation() {
    let _guard = lock_installed_networks();
    let dir = temp_dir("shares");
    let (a, b, c) = (
        "https://w1-a.example/relay",
        "https://w1-b.example/relay",
        "https://w1-c.example/relay",
    );
    turn_on(testnet_only(testnet_config(&format!("{a},{b},{c}"))), &dir);
    let config = installed_testnet();
    assert!(
        config.relay_weights_pq_key().is_some(),
        "the key is applied"
    );
    assert!(permitted(a) && permitted(b));

    config
        .take_relay_weights_v2(
            Network::Testnet,
            &object(&config, now(), &[0, 70, 30], &[1, 0, 0]),
        )
        .expect("a valid object is taken");
    assert_eq!(config.excluded_relays(), vec![true, false, false]);
    assert!(!permitted(a) && permitted(b) && permitted(c));
    // The choice of the installed configuration (the one the transport and the engine read)
    // never returns the excluded relay, and follows the shares.
    let networks = installed_networks();
    let host = example::TESTNET.gateway_host;
    let mut counts = [0usize; 3];
    for _ in 0..400 {
        let chosen = networks.choose_relay_for(host).unwrap();
        let index = [a, b, c].iter().position(|r| *r == chosen).unwrap();
        counts[index] += 1;
    }
    assert_eq!(counts[0], 0);
    assert!(counts[1] > counts[2], "{counts:?}");
    // Kept in the state file, mode 0600.
    let path = storage_path(&dir, Network::Testnet);
    let meta = std::fs::metadata(&path).expect("the state file");
    use std::os::unix::fs::PermissionsExt as _;
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    turn_off();
}

#[test]
fn the_policy_2_envelope_object_is_taken_where_the_envelope_is_accepted() {
    isolated(
        "ohttp_weights_v2::tests::the_policy_2_envelope_object_is_taken_where_the_envelope_is_accepted",
        the_policy_2_envelope_object_is_taken_where_the_envelope_is_accepted_in_isolation,
    );
}

fn the_policy_2_envelope_object_is_taken_where_the_envelope_is_accepted_in_isolation() {
    use crate::ohttp_envelope_bench::{ED25519_KEY, NOW, SLH_DSA_KEY};
    const POLICY_2: &[u8] = include_bytes!("../fixtures/ohttp_envelope_v2_policy2_synthetic.bin");
    let _guard = lock_installed_networks();
    let dir = temp_dir("envelope");
    // The relays the synthetic object was signed for.
    install_for_test(testnet_only(testnet_config(
        "https://relay-a.example/relay,https://relay-b.example/relay,https://relay-c.example/relay",
    )));
    let values =
        EnvelopeV2Values::from_config(ED25519_KEY, SLH_DSA_KEY, "", "", 0, "pq1", &pq_key_text())
            .unwrap();
    configure_envelope_v2(
        &crate::ohttp_state_files::SystemStateFiles,
        Some(&dir),
        None,
        Some(&values),
    )
    .unwrap();
    let config = installed_testnet();
    assert!(config.relay_weights_pq_key().is_some());
    let verifier = crate::ohttp_pq::envelope_v2(Network::Testnet).unwrap();
    let key = crate::ohttp_pq::accept_envelope_v2(
        &verifier,
        &crate::ohttp_pq::StateFailure::default(),
        POLICY_2,
        NOW,
        &KeySelection::LIBRARY,
        Some(&config),
    )
    .expect("the envelope is accepted");
    assert_eq!(key.floor, PqFloor::Pq1);
    // Its object (the first relay excluded) is held: at the envelope's time the first relay is
    // out.
    assert_eq!(config.excluded_relays_at(NOW), vec![true, false, false]);
    assert!(storage_path(&dir, Network::Testnet).exists());
    turn_off();
}

#[test]
fn without_the_key_the_configuration_is_exactly_the_version_1_one() {
    isolated(
        "ohttp_weights_v2::tests::without_the_key_the_configuration_is_exactly_the_version_1_one",
        without_the_key_the_configuration_is_exactly_the_version_1_one_in_isolation,
    );
}

fn without_the_key_the_configuration_is_exactly_the_version_1_one_in_isolation() {
    let _guard = lock_installed_networks();
    let base = testnet_only(testnet_config(
        "https://w2-a.example/relay,https://w2-b.example/relay",
    ));
    set_settings(None, None);
    install_for_test(base.clone());
    assert_eq!(*installed_networks(), base);
    assert!(installed_testnet().relay_weights_pq_key().is_none());
    assert!(permitted("https://w2-a.example/relay"));
    // A version 1 block is still read: the configuration has the Ed25519 key and no version 2
    // key (the block itself is covered by the FFI test of `ohttp.rs`).
    assert!(installed_testnet().relay_weights_key().is_some());
}

#[test]
fn a_malformed_key_or_one_without_the_envelope_leaves_version_1_and_is_no_error() {
    isolated(
        "ohttp_weights_v2::tests::a_malformed_key_or_one_without_the_envelope_leaves_version_1_and_is_no_error",
        a_malformed_key_or_one_without_the_envelope_leaves_version_1_and_is_no_error_in_isolation,
    );
}

fn a_malformed_key_or_one_without_the_envelope_leaves_version_1_and_is_no_error_in_isolation() {
    use crate::ohttp_envelope_bench::{ED25519_KEY, SLH_DSA_KEY};
    let _guard = lock_installed_networks();
    let base = testnet_only(testnet_config(
        "https://w3-a.example/relay,https://w3-b.example/relay",
    ));
    install_for_test(base.clone());
    let dir = temp_dir("malformed");
    let malformed =
        EnvelopeV2Values::from_config(ED25519_KEY, SLH_DSA_KEY, "", "", 0, "", "ml-dsa-87:1:00")
            .expect("a malformed relay weights key is no configuration error");
    configure_envelope_v2(
        &crate::ohttp_state_files::SystemStateFiles,
        Some(&dir),
        None,
        Some(&malformed),
    )
    .unwrap();
    assert_eq!(*installed_networks(), base);
    // A valid key without the version 2 envelope (no key pair): off too, no error.
    let no_envelope = EnvelopeV2Values::from_config("", "", "", "", 0, "", &pq_key_text()).unwrap();
    configure_envelope_v2(
        &crate::ohttp_state_files::SystemStateFiles,
        Some(&dir),
        None,
        Some(&no_envelope),
    )
    .unwrap();
    assert_eq!(*installed_networks(), base);
    // A network without the Ed25519 relay weights key: off, no error.
    let without_ed = testnet_only(
        OhttpConfig::new(OhttpConfigParams {
            relay_url: "https://w3-c.example/relay,https://w3-d.example/relay",
            ..example::TESTNET
        })
        .unwrap(),
    );
    install_for_test(without_ed.clone());
    let with_key =
        EnvelopeV2Values::from_config(ED25519_KEY, SLH_DSA_KEY, "", "", 0, "", &pq_key_text())
            .unwrap();
    configure_envelope_v2(
        &crate::ohttp_state_files::SystemStateFiles,
        Some(&dir),
        None,
        Some(&with_key),
    )
    .unwrap();
    assert_eq!(*installed_networks(), without_ed);
    assert!(!storage_path(&dir, Network::Testnet).exists());
    turn_off();
}

/// The restarted process of [`an_older_object_is_refused_after_a_restart`]: the state file it
/// names is loaded, then the older object is refused and the newer one held.
fn restarted(path: &Path) {
    let dir = path.parent().unwrap();
    let relays = "https://w4-a.example/relay,https://w4-b.example/relay";
    turn_on(testnet_only(testnet_config(relays)), dir);
    let config = installed_testnet();
    let older: Vec<u8> = std::fs::read(dir.join("older.bin")).unwrap();
    assert!(matches!(
        config.take_relay_weights_v2(Network::Testnet, &older),
        Err(RelayWeightsV2Refused::Rollback)
    ));
    assert_eq!(config.excluded_relays(), vec![false, true]);
}

#[test]
fn an_older_object_is_refused_after_a_restart() {
    isolated(
        "ohttp_weights_v2::tests::an_older_object_is_refused_after_a_restart",
        an_older_object_is_refused_after_a_restart_in_isolation,
    );
}

fn an_older_object_is_refused_after_a_restart_in_isolation() {
    if let Ok(path) = std::env::var(CHILD_STATE_FILE) {
        return restarted(Path::new(&path));
    }
    let _guard = lock_installed_networks();
    let dir = temp_dir("restart");
    let relays = "https://w4-a.example/relay,https://w4-b.example/relay";
    // The state as an earlier run of the app left it: the newer object taken and kept. Written
    // here through a storage in memory and copied to the state file, so that this process holds
    // no lock on the file the restarted one opens.
    let key = PqWeightsKey::parse(&pq_key_text()).unwrap();
    let config = testnet_config(relays)
        .with_relay_weights_pq_key(key.generation, &key.hex)
        .unwrap();
    let memory = std::sync::Arc::new(zodl_ohttp_client::VolatileRelayWeightsStorage::new());
    config
        .load_relay_weights_v2(Network::Testnet, memory.clone())
        .unwrap();
    let older = object(&config, now() - 60, &[50, 50], &[0, 0]);
    let newer = object(&config, now(), &[100, 0], &[0, 1]);
    config
        .take_relay_weights_v2(Network::Testnet, &newer)
        .unwrap();
    let record = memory
        .load()
        .unwrap()
        .expect("the record of the newer object");
    std::fs::write(storage_path(&dir, Network::Testnet), record).unwrap();
    std::fs::write(dir.join("older.bin"), &older).unwrap();
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "ohttp_weights_v2::tests::an_older_object_is_refused_after_a_restart",
            "--exact",
            "--test-threads=1",
        ])
        .env(CHILD_STATE_FILE, storage_path(&dir, Network::Testnet))
        .status()
        .unwrap();
    assert!(
        status.success(),
        "the restarted process refused the older object"
    );
    turn_off();
}

#[test]
fn a_storage_that_cannot_be_opened_locks_nobody_out() {
    isolated(
        "ohttp_weights_v2::tests::a_storage_that_cannot_be_opened_locks_nobody_out",
        a_storage_that_cannot_be_opened_locks_nobody_out_in_isolation,
    );
}

fn a_storage_that_cannot_be_opened_locks_nobody_out_in_isolation() {
    let _guard = lock_installed_networks();
    let dir = temp_dir("unavailable");
    // Another writer holds the file: the load is skipped and the state works from memory.
    let held =
        zodl_ohttp_client::FileRelayWeightsStorage::open(storage_path(&dir, Network::Testnet))
            .unwrap();
    let (a, b) = ("https://w5-a.example/relay", "https://w5-b.example/relay");
    turn_on(testnet_only(testnet_config(&format!("{a},{b}"))), &dir);
    let config = installed_testnet();
    assert!(
        installed_networks()
            .choose_relay_for(example::TESTNET.gateway_host)
            .is_some()
    );
    config
        .take_relay_weights_v2(
            Network::Testnet,
            &object(&config, now(), &[0, 100], &[1, 0]),
        )
        .expect("an object still applies from memory");
    assert!(!permitted(a) && permitted(b));
    drop(held);
    // A directory that does not exist (cannot be written): the same, no error.
    let missing = dir.join("missing");
    let (c, d) = ("https://w6-a.example/relay", "https://w6-b.example/relay");
    turn_on(testnet_only(testnet_config(&format!("{c},{d}"))), &missing);
    let config = installed_testnet();
    config
        .take_relay_weights_v2(
            Network::Testnet,
            &object(&config, now(), &[100, 0], &[0, 0]),
        )
        .expect("an object applies although it cannot be kept");
    assert_eq!(
        installed_networks().choose_relay_for(example::TESTNET.gateway_host),
        Some(c)
    );
    turn_off();
}

/// When the relay weights object alone is looked for (`ohttp_relay_sources::weights_only_sources`):
/// by the newest object held. One in force, or coming into force within 15 minutes, is the
/// newest: nothing is asked until its last quarter. With none (or one further ahead than that,
/// which the client would not hold) every permitted relay above weight 0 may be asked.
#[test]
fn the_object_alone_is_due_by_the_newest_object_held() {
    use crate::ohttp_relay_sources::weights_only_sources;
    const WEEK: u64 = 7 * 86_400;
    let config =
        testnet_config("https://relay-a.due.example/relay,https://relay-b.due.example/relay")
            .with_relay_weights_pq_key(1, &hex::encode(ml_key().verifying_key().encode()))
            .unwrap();
    let relays: Vec<String> = config.relays().iter().map(|r| r.url().to_owned()).collect();
    // No object held: every relay.
    let seq = now();
    assert_eq!(weights_only_sources(&config, seq), relays);

    // An object valid from `seq - 300` for a week; the first relay has all the weight.
    config
        .take_relay_weights_v2_for(
            Network::Testnet,
            &object(&config, seq, &[100, 0], &[0, 0]),
            seq,
        )
        .unwrap();
    let (not_before, not_after) = (seq - 300, seq - 300 + WEEK);
    // In force and young: not due.
    assert!(weights_only_sources(&config, seq).is_empty());
    assert!(weights_only_sources(&config, not_after - WEEK / 4 - 1).is_empty());
    // Its last quarter: due, and only the relay above weight 0 is asked.
    assert_eq!(
        weights_only_sources(&config, not_after - WEEK / 4),
        relays[..1]
    );
    assert_eq!(weights_only_sources(&config, not_after - 100), relays[..1]);
    // Not in force yet (the clock allowance is 300 s) but within 15 minutes: it counts.
    assert!(weights_only_sources(&config, not_before - 300 - 600).is_empty());
    assert!(weights_only_sources(&config, not_before - 300 - 900).is_empty());
    // Further ahead than that: as with no object, every relay (no shares are in force).
    assert_eq!(
        weights_only_sources(&config, not_before - 300 - 901),
        relays
    );
    // Past its end: due again, every relay.
    assert_eq!(weights_only_sources(&config, not_after + 301), relays);
}
