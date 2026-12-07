//! The OHTTP configuration the app installs at launch.
//!
//! The library carries no OHTTP endpoint or key. [`zcashlc_ohttp_configure`] installs the
//! configuration of mainnet and testnet, one value for the whole process, and every OHTTP path of
//! the FFI reads it through [`installed_networks`]: the key-configuration check and the relay,
//! gateway and DNS lookups of the Swift transport (`ohttp.rs`), the refusal to dial a gateway over
//! Tor (`tor.rs`), each start of the Slipstream engine and the provisioning anchor (`lib.rs`), and
//! each voting session as it opens (`voting/route.rs`).
//!
//! The gateway host lists ([`installed_third_party_hosts`]) are kept with the configuration: a
//! new configuration forgets them, and its lists start from the compiled bootstrap list.
//!
//! Until a configuration is installed, and for a network passed as null, OHTTP is off: no host is
//! that network's gateway, so its servers are plain servers.

use std::ffi::CString;
use std::os::raw::c_char;
use std::slice;
use std::sync::{Arc, LazyLock, PoisonError, RwLock};

use anyhow::anyhow;
use ffi_helpers::panic::catch_panic;
use slipstream_core::ohttp::ThirdPartyHostLists;
use zodl_ohttp_client::{
    ConfigField, Network, OhttpConfig, OhttpConfigParams, OhttpNetworks, RelayWeightsStatus,
};

use crate::{unwrap_exc_or, unwrap_exc_or_null};

/// The installed configuration together with the gateway host lists that belong to it, and the
/// configuration as the app passed it (`base`): `networks` is `base` with the post-quantum relay
/// weights keys of the networks that have version 2 relay weights on
/// ([`crate::ohttp_weights_v2::apply`]).
#[derive(Clone)]
struct Installed {
    base: Arc<OhttpNetworks>,
    networks: Arc<OhttpNetworks>,
    hosts: Arc<ThirdPartyHostLists>,
}

impl Installed {
    /// The pair for `base` (with the relay weights keys applied), whose host lists start from the
    /// compiled bootstrap list.
    fn new(base: OhttpNetworks) -> Self {
        let networks = Arc::new(crate::ohttp_weights_v2::apply(&base));
        let hosts = Arc::new(ThirdPartyHostLists::new(
            Arc::clone(&networks),
            crate::ohttp_hosts::BOOTSTRAP_THIRD_PARTY_HOSTS,
        ));
        Self {
            base: Arc::new(base),
            networks,
            hosts,
        }
    }
}

/// The installed configuration and its host lists. A new pair replaces it whole and none is
/// edited in place, so a reader that keeps an `Arc` keeps one complete configuration.
static INSTALLED: LazyLock<RwLock<Installed>> =
    LazyLock::new(|| RwLock::new(Installed::new(OhttpNetworks::default())));

/// The configuration installed now; both networks are off until [`zcashlc_ohttp_configure`]
/// succeeds. A caller that looks up more than one thing reads it once and keeps the `Arc`, so
/// that its lookups agree with each other even if the app installs another configuration
/// meanwhile.
pub(crate) fn installed_networks() -> Arc<OhttpNetworks> {
    Arc::clone(
        &INSTALLED
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .networks,
    )
}

/// The gateway host lists installed now, which belong to the configuration of
/// [`installed_networks`] (`networks()` of the lists is that very `Arc`). Installing another
/// configuration forgets the lists: the new ones start from the bootstrap list again.
pub(crate) fn installed_third_party_hosts() -> Arc<ThirdPartyHostLists> {
    Arc::clone(
        &INSTALLED
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .hosts,
    )
}

/// Replaces the installed configuration with `networks`, and the host lists with new ones. The
/// relay weights state of the networks with version 2 relay weights on is loaded first, under
/// the lock, so that no reader gets the new configuration before the exclusions stored for it
/// apply (the crate keeps the state by the keys and the relay list, not by the instance).
fn install(files: &dyn crate::ohttp_state_files::StateFiles, networks: OhttpNetworks) {
    let installed = Installed::new(networks);
    let mut current = INSTALLED.write().unwrap_or_else(PoisonError::into_inner);
    crate::ohttp_weights_v2::load_states(files, &installed.networks);
    *current = installed;
    drop(current);
    crate::ohttp_pq::bump_config_epoch();
}

/// Applies the relay weights settings in force again to the configuration the app installed
/// (after the post-quantum settings changed). The installed configuration and its host lists
/// stay as they are when the result is the same.
pub(crate) fn reapply(files: &dyn crate::ohttp_state_files::StateFiles) {
    let mut installed = INSTALLED.write().unwrap_or_else(PoisonError::into_inner);
    let networks = crate::ohttp_weights_v2::apply(&installed.base);
    if networks != *installed.networks {
        let next = Installed::new((*installed.base).clone());
        // Loaded before the configuration is published, as in `install`.
        crate::ohttp_weights_v2::load_states(files, &next.networks);
        *installed = next;
    } else {
        crate::ohttp_weights_v2::load_states(files, &installed.networks);
    }
}

/// The OHTTP configuration of one network, as [`zcashlc_ohttp_configure`] takes it: four UTF-8
/// strings, each a pointer and a length in bytes, without a terminating NUL.
///
/// Version 1 of the layout: a later layout gets a new name, so a caller built against this one
/// keeps working.
#[repr(C)]
pub struct FfiOhttpNetworkConfigV1 {
    /// The gateway's host name, which is also the inner `:authority` of light client server
    /// requests: a lower-case bare DNS host name (no scheme, port, path or trailing dot).
    pub(crate) gateway_host: *const u8,
    pub(crate) gateway_host_len: usize,
    /// The URL sealed requests are posted to: `https://`, a host, an optional port and an
    /// optional path, without userinfo, query or fragment.
    pub(crate) relay_url: *const u8,
    pub(crate) relay_url_len: usize,
    /// The DNS TXT name of the gateway's signed key configuration: a lower-case bare DNS host
    /// name.
    pub(crate) keys_dns_name: *const u8,
    pub(crate) keys_dns_name_len: usize,
    /// The key-configuration signing key: a raw Ed25519 public key as 64 hex digits.
    pub(crate) signing_pubkey: *const u8,
    pub(crate) signing_pubkey_len: usize,
}

/// The OHTTP configuration of one network, as [`zcashlc_ohttp_configure_v2`] takes it: the values
/// of [`FfiOhttpNetworkConfigV1`], in its order, then the relay weights key, each a pointer and a
/// length in bytes, UTF-8 without a terminating NUL.
///
/// Version 2 of the layout: a later layout gets a new name, so a caller built against this one
/// keeps working.
#[repr(C)]
pub struct FfiOhttpNetworkConfigV2 {
    /// As in [`FfiOhttpNetworkConfigV1`].
    pub(crate) gateway_host: *const u8,
    pub(crate) gateway_host_len: usize,
    /// As in [`FfiOhttpNetworkConfigV1`].
    pub(crate) relay_url: *const u8,
    pub(crate) relay_url_len: usize,
    /// As in [`FfiOhttpNetworkConfigV1`].
    pub(crate) keys_dns_name: *const u8,
    pub(crate) keys_dns_name_len: usize,
    /// As in [`FfiOhttpNetworkConfigV1`].
    pub(crate) signing_pubkey: *const u8,
    pub(crate) signing_pubkey_len: usize,
    /// The key the gateway's relay weights block is signed with: a raw Ed25519 public key as 64
    /// hex digits, not the signing key of either network nor the other network's relay weights
    /// key. Empty (length zero): no key, no block is read and the relays keep equal shares.
    pub(crate) relay_weights_pubkey: *const u8,
    pub(crate) relay_weights_pubkey_len: usize,
}

impl FfiOhttpNetworkConfigV1 {
    /// This configuration in the layout of version 2, without a relay weights key.
    fn to_v2(&self) -> FfiOhttpNetworkConfigV2 {
        FfiOhttpNetworkConfigV2 {
            gateway_host: self.gateway_host,
            gateway_host_len: self.gateway_host_len,
            relay_url: self.relay_url,
            relay_url_len: self.relay_url_len,
            keys_dns_name: self.keys_dns_name,
            keys_dns_name_len: self.keys_dns_name_len,
            signing_pubkey: self.signing_pubkey,
            signing_pubkey_len: self.signing_pubkey_len,
            relay_weights_pubkey: std::ptr::null(),
            relay_weights_pubkey_len: 0,
        }
    }
}

/// Installs the OHTTP configuration of mainnet and testnet, replacing the one installed before,
/// without relay weights keys: [`zcashlc_ohttp_configure_v2`] with each network's
/// `relay_weights_pubkey` empty.
///
/// A null `mainnet` or `testnet` turns OHTTP off for that network: its gateway host is then a
/// plain server. A non-null one must carry all four values, each checked by its rule (see
/// [`FfiOhttpNetworkConfigV1`]), and the two networks must not share a value (ignoring ASCII
/// case).
///
/// Returns `true` once the configuration is installed. On `false` the configuration installed
/// before is kept, and the thread's last error names the network, the field and the rule it
/// breaks, never the value.
///
/// Call it at launch, before anything uses OHTTP. A Slipstream sync pass and a voting session
/// keep the configuration they started with; the next start or session reads the new one. The
/// values are copied: the caller's buffers are not kept after the call.
///
/// # Safety
///
/// - `mainnet` and `testnet` must each be null or point to an [`FfiOhttpNetworkConfigV1`] that
///   is valid for reads for the duration of the call.
/// - In each of them, every `(pointer, length)` pair must be valid for reads for `length` bytes,
///   with an alignment of `1`, or have a length of zero, and the memory must not be mutated for
///   the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_configure(
    mainnet: *const FfiOhttpNetworkConfigV1,
    testnet: *const FfiOhttpNetworkConfigV1,
) -> bool {
    let mainnet = unsafe { mainnet.as_ref() }.map(FfiOhttpNetworkConfigV1::to_v2);
    let testnet = unsafe { testnet.as_ref() }.map(FfiOhttpNetworkConfigV1::to_v2);
    unsafe {
        zcashlc_ohttp_configure_v2(
            mainnet
                .as_ref()
                .map_or(std::ptr::null(), std::ptr::from_ref),
            testnet
                .as_ref()
                .map_or(std::ptr::null(), std::ptr::from_ref),
        )
    }
}

/// Installs the OHTTP configuration of mainnet and testnet, replacing the one installed before,
/// as [`zcashlc_ohttp_configure`] does, with each network's optional relay weights key
/// ([`FfiOhttpNetworkConfigV2::relay_weights_pubkey`]). With a key, a valid relay weights block
/// in the gateway's signed key configuration sets the shares of the network's relays while it is
/// valid; without one (empty) the configuration is exactly that of [`zcashlc_ohttp_configure`].
///
/// Returns `true` once the configuration is installed. On `false` the configuration installed
/// before is kept, and the thread's last error names the network, the field
/// (`relay_weights_pubkey` for a malformed key, the network's own signing key or a key of the
/// other network) and the rule it breaks, never the value.
///
/// # Safety
///
/// - `mainnet` and `testnet` must each be null or point to an [`FfiOhttpNetworkConfigV2`] that
///   is valid for reads for the duration of the call.
/// - In each of them, every `(pointer, length)` pair must be valid for reads for `length` bytes,
///   with an alignment of `1`, or have a length of zero, and the memory must not be mutated for
///   the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcashlc_ohttp_configure_v2(
    mainnet: *const FfiOhttpNetworkConfigV2,
    testnet: *const FfiOhttpNetworkConfigV2,
) -> bool {
    let res = catch_panic(|| {
        let mainnet = unsafe { network_config(Network::Mainnet, mainnet) }?;
        let testnet = unsafe { network_config(Network::Testnet, testnet) }?;
        install(
            &crate::ohttp_state_files::SystemStateFiles,
            OhttpNetworks::new(mainnet, testnet)?,
        );
        Ok(true)
    });
    unwrap_exc_or(res, false)
}

/// Returns the id of the relay weights block that sets the shares of mainnet's (`false`) or
/// testnet's (`true`) relays now, for a diagnostics screen, or an empty string for the app's own
/// (equal) shares: no relay weights key, no valid block held, or OHTTP off for the network.
/// Returns null only on an error, with the thread's last error set. The string is freed with
/// `zcashlc_string_free`.
#[unsafe(no_mangle)]
pub extern "C" fn zcashlc_ohttp_relay_weights_block_id(is_testnet: bool) -> *mut c_char {
    let res = catch_panic(|| {
        let network = if is_testnet {
            Network::Testnet
        } else {
            Network::Mainnet
        };
        let id = match installed_networks()
            .get(network)
            .map(OhttpConfig::relay_weights)
        {
            Some(RelayWeightsStatus::Block(block)) => block.id(),
            _ => String::new(),
        };
        Ok(CString::new(id)?.into_raw())
    });
    unwrap_exc_or_null(res)
}

/// The configuration of `network` that `config` points to, or `None` (OHTTP off) for null.
///
/// # Safety
///
/// As for [`zcashlc_ohttp_configure_v2`].
unsafe fn network_config(
    network: Network,
    config: *const FfiOhttpNetworkConfigV2,
) -> anyhow::Result<Option<OhttpConfig>> {
    let Some(config) = (unsafe { config.as_ref() }) else {
        return Ok(None);
    };
    let params = unsafe {
        OhttpConfigParams {
            gateway_host: value(
                network,
                ConfigField::GatewayHost,
                config.gateway_host,
                config.gateway_host_len,
            )?,
            relay_url: value(
                network,
                ConfigField::RelayUrl,
                config.relay_url,
                config.relay_url_len,
            )?,
            keys_dns_name: value(
                network,
                ConfigField::KeysDnsName,
                config.keys_dns_name,
                config.keys_dns_name_len,
            )?,
            signing_pubkey: value(
                network,
                ConfigField::SigningPubkey,
                config.signing_pubkey,
                config.signing_pubkey_len,
            )?,
        }
    };
    let relay_weights_pubkey = unsafe {
        value_named(
            network,
            "relay_weights_pubkey",
            config.relay_weights_pubkey,
            config.relay_weights_pubkey_len,
        )?
    };
    let config =
        OhttpConfig::new(params).map_err(|error| anyhow!("{}: {error}", network.as_str()))?;
    // An empty key is none: the configuration is exactly as without one.
    config
        .with_relay_weights_key(relay_weights_pubkey)
        .map(Some)
        .map_err(|error| anyhow!("{}: {error}", network.as_str()))
}

/// The value of `field` in `network`'s configuration: `len` bytes at `ptr`, which must be UTF-8.
/// An error names the network and the field, never the bytes.
///
/// # Safety
///
/// When `len` is non-zero, `ptr` must be null or valid for reads for `len` bytes, with an
/// alignment of `1`, and the memory must not be mutated while the value is in use.
unsafe fn value<'a>(
    network: Network,
    field: ConfigField,
    ptr: *const u8,
    len: usize,
) -> anyhow::Result<&'a str> {
    unsafe { value_named(network, field, ptr, len) }
}

/// [`value`] for a field named by `field`'s `Display`, which need not be a [`ConfigField`].
///
/// # Safety
///
/// As for [`value`].
unsafe fn value_named<'a>(
    network: Network,
    field: impl std::fmt::Display,
    ptr: *const u8,
    len: usize,
) -> anyhow::Result<&'a str> {
    let bytes = if len == 0 {
        &[][..]
    } else if ptr.is_null() {
        return Err(anyhow!(
            "{}: OHTTP configuration: {field} is a null pointer with a non-zero length",
            network.as_str()
        ));
    } else {
        unsafe { slice::from_raw_parts(ptr, len) }
    };
    std::str::from_utf8(bytes).map_err(|_| {
        anyhow!(
            "{}: OHTTP configuration: {field} is not UTF-8",
            network.as_str()
        )
    })
}

/// Serializes the tests that install a configuration or read the installed one: it is
/// process-wide, and the test harness runs tests on parallel threads of one process. Every test
/// that touches it holds [`InstalledNetworksGuard`] for its whole body and installs what it needs
/// first.
#[cfg(test)]
static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Exclusive use of the installed configuration for one test, with the configuration installed
/// before (and its host lists) put back when the test ends.
#[cfg(test)]
pub(crate) struct InstalledNetworksGuard {
    /// Held for the guard's lifetime; dropped after [`Drop::drop`] restores.
    _lock: std::sync::MutexGuard<'static, ()>,
    previous: Installed,
}

#[cfg(test)]
impl Drop for InstalledNetworksGuard {
    fn drop(&mut self) {
        // Restored after a failed test too, so that the tests that run afterwards do not inherit
        // its configuration.
        *INSTALLED.write().unwrap_or_else(PoisonError::into_inner) = self.previous.clone();
    }
}

/// Takes the installed configuration for the duration of the calling test.
#[cfg(test)]
pub(crate) fn lock_installed_networks() -> InstalledNetworksGuard {
    // A test that failed while holding the lock does not fail the others.
    let lock = TEST_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    InstalledNetworksGuard {
        _lock: lock,
        previous: INSTALLED
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone(),
    }
}

/// Installs `networks` as [`zcashlc_ohttp_configure`] does, for a test that holds
/// [`lock_installed_networks`].
#[cfg(test)]
pub(crate) fn install_for_test(networks: OhttpNetworks) {
    install(&crate::ohttp_state_files::SystemStateFiles, networks);
}

/// The example configuration of the tests: RFC 2606 names, and the public keys of RFC 8032 §7.1
/// TEST 1 (mainnet) and TEST 2 (testnet) as signing keys.
#[cfg(test)]
pub(crate) mod example {
    use zodl_ohttp_client::{OhttpConfig, OhttpConfigParams, OhttpNetworks};

    /// Mainnet's example values.
    pub(crate) const MAINNET: OhttpConfigParams<'static> = OhttpConfigParams {
        gateway_host: "ohttp-gateway.example",
        relay_url: "https://relay-mainnet.example/relay",
        keys_dns_name: "mainnet.ohttp-keys.example",
        signing_pubkey: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    };

    /// Testnet's example values.
    pub(crate) const TESTNET: OhttpConfigParams<'static> = OhttpConfigParams {
        gateway_host: "ohttp-gateway-testnet.example",
        relay_url: "https://relay-testnet.example/relay",
        keys_dns_name: "testnet.ohttp-keys.example",
        signing_pubkey: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    };

    /// The configuration of `params`, which must be valid.
    pub(crate) fn config(params: OhttpConfigParams<'_>) -> OhttpConfig {
        OhttpConfig::new(params).expect("valid example values")
    }

    /// Both networks on, with the example values.
    pub(crate) fn networks() -> OhttpNetworks {
        OhttpNetworks::new(Some(config(MAINNET)), Some(config(TESTNET))).expect("example networks")
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;
    use std::os::raw::c_char;
    use std::ptr;

    use super::*;
    use crate::{zcashlc_clear_last_error, zcashlc_error_message_utf8, zcashlc_last_error_length};

    #[test]
    fn the_installed_lists_follow_the_installed_configuration() {
        use slipstream_core::ohttp::NetworkType;
        let _guard = lock_installed_networks();
        install_for_test(OhttpNetworks::default());
        let off = installed_third_party_hosts();
        assert!(off.hosts(NetworkType::Main).is_none());
        assert!(off.hosts(NetworkType::Test).is_none());

        install_for_test(example::networks());
        let lists = installed_third_party_hosts();
        assert!(Arc::ptr_eq(lists.networks(), &installed_networks()));
        for network in [NetworkType::Main, NetworkType::Test] {
            let hosts = lists.hosts(network).expect("configured");
            assert_eq!(
                hosts.bootstrap_len(),
                crate::ohttp_hosts::BOOTSTRAP_THIRD_PARTY_HOSTS.len()
            );
        }

        // Another configuration starts from the bootstrap list again, in new lists.
        install_for_test(example::networks());
        assert!(!Arc::ptr_eq(&lists, &installed_third_party_hosts()));
    }

    /// `params` as the C caller passes them: each value a pointer to its bytes and their length.
    fn ffi(params: &OhttpConfigParams<'_>) -> FfiOhttpNetworkConfigV1 {
        FfiOhttpNetworkConfigV1 {
            gateway_host: params.gateway_host.as_ptr(),
            gateway_host_len: params.gateway_host.len(),
            relay_url: params.relay_url.as_ptr(),
            relay_url_len: params.relay_url.len(),
            keys_dns_name: params.keys_dns_name.as_ptr(),
            keys_dns_name_len: params.keys_dns_name.len(),
            signing_pubkey: params.signing_pubkey.as_ptr(),
            signing_pubkey_len: params.signing_pubkey.len(),
        }
    }

    /// `params` with the relay weights key `key`, in the layout of version 2.
    fn ffi_v2(params: &OhttpConfigParams<'_>, key: &str) -> FfiOhttpNetworkConfigV2 {
        let mut config = ffi(params).to_v2();
        config.relay_weights_pubkey = key.as_ptr();
        config.relay_weights_pubkey_len = key.len();
        config
    }

    /// [`zcashlc_ohttp_configure_v2`] on `mainnet` and `testnet`, each with its relay weights key.
    fn configure_v2(
        mainnet: Option<(OhttpConfigParams<'_>, &str)>,
        testnet: Option<(OhttpConfigParams<'_>, &str)>,
    ) -> bool {
        let mainnet = mainnet.map(|(params, key)| ffi_v2(&params, key));
        let testnet = testnet.map(|(params, key)| ffi_v2(&params, key));
        unsafe {
            zcashlc_ohttp_configure_v2(
                mainnet.as_ref().map_or(ptr::null(), ptr::from_ref),
                testnet.as_ref().map_or(ptr::null(), ptr::from_ref),
            )
        }
    }

    /// [`zcashlc_ohttp_relay_weights_block_id`] as a Rust string.
    fn block_id(is_testnet: bool) -> String {
        let id = zcashlc_ohttp_relay_weights_block_id(is_testnet);
        assert!(!id.is_null());
        let text = unsafe { CStr::from_ptr(id) }.to_str().unwrap().to_owned();
        unsafe { crate::zcashlc_string_free(id) };
        text
    }

    /// Example relay weights keys: the public keys of RFC 8032 §7.1 TEST 3 (mainnet) and
    /// TEST 1024 (testnet), distinct from the example signing keys.
    const MAINNET_WEIGHTS_KEY: &str =
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025";
    const TESTNET_WEIGHTS_KEY: &str =
        "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e";

    #[test]
    fn configure_v2_without_a_relay_weights_key_is_configure() {
        let _guard = lock_installed_networks();
        install_for_test(OhttpNetworks::default());
        assert!(configure_v2(
            Some((example::MAINNET, "")),
            Some((example::TESTNET, ""))
        ));
        let installed = installed_networks();
        assert_eq!(*installed, example::networks());
        for network in [Network::Mainnet, Network::Testnet] {
            let config = installed.get(network).unwrap();
            assert!(config.relay_weights_key().is_none());
            assert_eq!(config.relay_weights(), RelayWeightsStatus::AppDefaults);
        }
        assert_eq!(block_id(false), "");
        assert_eq!(block_id(true), "");
        // OHTTP off: no block either.
        install_for_test(OhttpNetworks::default());
        assert_eq!(block_id(false), "");
    }

    #[test]
    fn configure_v2_sets_a_valid_relay_weights_key() {
        let _guard = lock_installed_networks();
        install_for_test(OhttpNetworks::default());
        assert!(configure_v2(
            Some((example::MAINNET, MAINNET_WEIGHTS_KEY)),
            Some((example::TESTNET, TESTNET_WEIGHTS_KEY))
        ));
        let installed = installed_networks();
        assert_ne!(*installed, example::networks());
        for network in [Network::Mainnet, Network::Testnet] {
            let config = installed.get(network).unwrap();
            assert!(config.relay_weights_key().is_some());
            // No block held yet: the app's shares.
            assert_eq!(config.relay_weights(), RelayWeightsStatus::AppDefaults);
        }
        assert_eq!(block_id(false), "");
        assert_eq!(
            installed.relay_for(example::MAINNET.gateway_host),
            Some(example::MAINNET.relay_url)
        );
    }

    #[test]
    fn configure_v2_refuses_a_bad_relay_weights_key_naming_the_field() {
        let _guard = lock_installed_networks();
        install_for_test(example::networks());
        let malformed = "zz".repeat(32);
        let cases = [
            // Not 64 hex digits.
            (Network::Testnet, malformed.as_str(), Network::Testnet),
            // The network's own signing key.
            (
                Network::Mainnet,
                example::MAINNET.signing_pubkey,
                Network::Mainnet,
            ),
            // The other network's signing key.
            (
                Network::Mainnet,
                example::TESTNET.signing_pubkey,
                Network::Mainnet,
            ),
            // The other network's relay weights key: both networks' keys are crossed, and the
            // error names mainnet.
            (Network::Testnet, MAINNET_WEIGHTS_KEY, Network::Mainnet),
        ];
        for (network, key, named) in cases {
            let (mainnet_key, testnet_key) = match network {
                Network::Mainnet => (key, ""),
                Network::Testnet => (MAINNET_WEIGHTS_KEY, key),
            };
            zcashlc_clear_last_error();
            assert!(!configure_v2(
                Some((example::MAINNET, mainnet_key)),
                Some((example::TESTNET, testnet_key))
            ));
            let message = last_error_message();
            assert!(
                !message.contains(key),
                "the error quotes the key: {message}"
            );
            // Every refusal names the network and the relay weights key field.
            assert!(message.contains("relay_weights_pubkey"), "{message}");
            assert!(message.contains(named.as_str()), "{message}");
            // The configuration installed before stays.
            assert_eq!(*installed_networks(), example::networks());
        }

        // Bytes that are not UTF-8 are refused naming the field.
        let not_utf8 = [0xff, 0xfe];
        let mut config = ffi(&example::TESTNET).to_v2();
        config.relay_weights_pubkey = not_utf8.as_ptr();
        config.relay_weights_pubkey_len = not_utf8.len();
        zcashlc_clear_last_error();
        assert!(!unsafe { zcashlc_ohttp_configure_v2(ptr::null(), &config) });
        let message = last_error_message();
        assert!(message.contains("testnet"), "{message}");
        assert!(message.contains("relay_weights_pubkey"), "{message}");

        zcashlc_clear_last_error();
    }

    /// [`zcashlc_ohttp_configure`] on the C structures of `mainnet` and `testnet`, `None` passed
    /// as null.
    fn configure(
        mainnet: Option<&FfiOhttpNetworkConfigV1>,
        testnet: Option<&FfiOhttpNetworkConfigV1>,
    ) -> bool {
        unsafe {
            zcashlc_ohttp_configure(
                mainnet.map_or(ptr::null(), ptr::from_ref),
                testnet.map_or(ptr::null(), ptr::from_ref),
            )
        }
    }

    /// [`configure`] with the values of `mainnet` and `testnet`.
    fn configure_values(
        mainnet: Option<OhttpConfigParams<'_>>,
        testnet: Option<OhttpConfigParams<'_>>,
    ) -> bool {
        configure(
            mainnet.as_ref().map(ffi).as_ref(),
            testnet.as_ref().map(ffi).as_ref(),
        )
    }

    /// The thread's last error.
    fn last_error_message() -> String {
        let len = zcashlc_last_error_length();
        assert!(len > 0, "no last error");
        let mut error = vec![0u8; len as usize];
        let copied =
            unsafe { zcashlc_error_message_utf8(error.as_mut_ptr().cast::<c_char>(), len) };
        assert_eq!(copied, len);
        unsafe { CStr::from_ptr(error.as_ptr().cast::<c_char>()) }
            .to_str()
            .unwrap()
            .to_owned()
    }

    /// The configuration of `params` as `network`'s, the other network off.
    fn only(network: Network, params: OhttpConfigParams<'_>) -> OhttpNetworks {
        let config = Some(example::config(params));
        match network {
            Network::Mainnet => OhttpNetworks::new(config, None),
            Network::Testnet => OhttpNetworks::new(None, config),
        }
        .expect("one network")
    }

    #[test]
    fn configure_installs_both_networks() {
        let _guard = lock_installed_networks();
        install_for_test(OhttpNetworks::default());

        assert!(configure_values(
            Some(example::MAINNET),
            Some(example::TESTNET)
        ));
        let installed = installed_networks();
        assert_eq!(*installed, example::networks());
        assert_eq!(
            installed.relay_for(example::MAINNET.gateway_host),
            Some(example::MAINNET.relay_url)
        );
        assert_eq!(
            installed.relay_for(example::TESTNET.gateway_host),
            Some(example::TESTNET.relay_url)
        );
    }

    #[test]
    fn configure_with_null_turns_network_off() {
        let _guard = lock_installed_networks();
        install_for_test(example::networks());

        assert!(configure_values(Some(example::MAINNET), None));
        let installed = installed_networks();
        assert_eq!(*installed, only(Network::Mainnet, example::MAINNET));
        assert!(installed.get(Network::Testnet).is_none());
        assert_eq!(installed.relay_for(example::TESTNET.gateway_host), None);

        assert!(configure_values(None, Some(example::TESTNET)));
        assert_eq!(
            *installed_networks(),
            only(Network::Testnet, example::TESTNET)
        );

        assert!(configure_values(None, None));
        assert_eq!(*installed_networks(), OhttpNetworks::default());
    }

    #[test]
    fn configure_rejects_invalid_value_naming_field() {
        let _guard = lock_installed_networks();
        install_for_test(OhttpNetworks::default());

        // One broken value at a time, in either network: the error names the network and the
        // field, and quotes no value, neither the refused one nor any other.
        let cases: [(Network, &str, OhttpConfigParams<'_>); 6] = [
            (
                Network::Mainnet,
                "gateway_host",
                OhttpConfigParams {
                    gateway_host: "OHTTP-Gateway.example",
                    ..example::MAINNET
                },
            ),
            (
                Network::Mainnet,
                "relay_url",
                OhttpConfigParams {
                    relay_url: "http://relay-mainnet.example/relay",
                    ..example::MAINNET
                },
            ),
            (
                Network::Mainnet,
                "gateway_host",
                OhttpConfigParams {
                    gateway_host: "",
                    ..example::MAINNET
                },
            ),
            (
                Network::Testnet,
                "keys_dns_name",
                OhttpConfigParams {
                    keys_dns_name: "testnet.ohttp-keys.example.",
                    ..example::TESTNET
                },
            ),
            (
                Network::Testnet,
                "signing_pubkey",
                OhttpConfigParams {
                    signing_pubkey: "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af466",
                    ..example::TESTNET
                },
            ),
            (
                Network::Testnet,
                "relay_url",
                OhttpConfigParams {
                    relay_url: "https://relay-testnet.example/relay?network=testnet",
                    ..example::TESTNET
                },
            ),
        ];
        for (network, field, params) in cases {
            let (mainnet, testnet) = match network {
                Network::Mainnet => (params, example::TESTNET),
                Network::Testnet => (example::MAINNET, params),
            };
            zcashlc_clear_last_error();
            assert!(!configure_values(Some(mainnet), Some(testnet)), "{field}");
            let message = last_error_message();
            assert!(message.contains(field), "{message}");
            assert!(message.contains(network.as_str()), "{message}");
            for value in [mainnet, testnet].iter().flat_map(|params| {
                [
                    params.gateway_host,
                    params.relay_url,
                    params.keys_dns_name,
                    params.signing_pubkey,
                ]
            }) {
                assert!(
                    value.is_empty() || !message.contains(value),
                    "the error quotes a value: {message}"
                );
            }
        }

        // Bytes that are not UTF-8, and a length without its bytes, are refused naming the
        // field too.
        let not_utf8 = [0xff, 0xfe];
        let mut config = ffi(&example::TESTNET);
        config.keys_dns_name = not_utf8.as_ptr();
        config.keys_dns_name_len = not_utf8.len();
        zcashlc_clear_last_error();
        assert!(!configure(Some(&ffi(&example::MAINNET)), Some(&config)));
        let message = last_error_message();
        assert!(message.contains("testnet"), "{message}");
        assert!(message.contains("keys_dns_name"), "{message}");

        let mut config = ffi(&example::MAINNET);
        config.signing_pubkey = ptr::null();
        zcashlc_clear_last_error();
        assert!(!configure(Some(&config), None));
        let message = last_error_message();
        assert!(message.contains("mainnet"), "{message}");
        assert!(message.contains("signing_pubkey"), "{message}");

        zcashlc_clear_last_error();
    }

    #[test]
    fn configure_replaces_previous_configuration() {
        let _guard = lock_installed_networks();
        install_for_test(OhttpNetworks::default());
        assert!(configure_values(
            Some(example::MAINNET),
            Some(example::TESTNET)
        ));
        let before = installed_networks();

        // The mainnet values, now as testnet's configuration, and mainnet off: nothing of the
        // first configuration survives, neither a network nor a host's network.
        assert!(configure_values(None, Some(example::MAINNET)));
        let installed = installed_networks();
        assert_eq!(*installed, only(Network::Testnet, example::MAINNET));
        assert!(installed.get(Network::Mainnet).is_none());
        assert_eq!(
            installed.network_of_host(example::MAINNET.gateway_host),
            Some(Network::Testnet)
        );
        assert_eq!(installed.relay_for(example::TESTNET.gateway_host), None);

        // A reader that took the configuration before keeps that one, whole.
        assert_eq!(*before, example::networks());
    }

    #[test]
    fn failed_configure_keeps_previous_configuration() {
        let _guard = lock_installed_networks();
        install_for_test(example::networks());

        // An invalid value in one network installs neither network.
        let broken_testnet = OhttpConfigParams {
            relay_url: "https://relay-testnet.example/relay#keys",
            ..example::TESTNET
        };
        zcashlc_clear_last_error();
        assert!(!configure_values(
            Some(example::MAINNET),
            Some(broken_testnet)
        ));
        assert_eq!(*installed_networks(), example::networks());

        // Networks that share a value are refused as a pair.
        let shared = OhttpConfigParams {
            relay_url: example::MAINNET.relay_url,
            ..example::TESTNET
        };
        zcashlc_clear_last_error();
        assert!(!configure_values(Some(example::MAINNET), Some(shared)));
        let message = last_error_message();
        assert!(message.contains("relay_url"), "{message}");
        assert!(!message.contains(example::MAINNET.relay_url), "{message}");
        assert_eq!(*installed_networks(), example::networks());

        // With OHTTP off before, a refused configuration leaves it off rather than half on.
        install_for_test(OhttpNetworks::default());
        assert!(!configure_values(
            Some(example::MAINNET),
            Some(broken_testnet)
        ));
        assert_eq!(*installed_networks(), OhttpNetworks::default());

        zcashlc_clear_last_error();
    }
}
