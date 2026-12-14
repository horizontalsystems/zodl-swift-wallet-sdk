//! What the Slipstream engine shares with this library's own OHTTP and TLS: the process-wide TLS
//! provider and the version 2 key-configuration envelope verifiers.
//!
//! - **TLS provider.** The engine builds its TLS clients on aws-lc-rs with X25519MLKEM768 offered
//!   first. Arti (the Tor client of [`crate::tor`] and of the engine) and `zcash_client_backend`'s
//!   Tor HTTP client build theirs from the process-wide default provider instead, and
//!   `zcash_client_backend::tor::Client::create` and the voting crate install ring as that default
//!   when nothing is installed yet. [`install_tls_provider`] installs the engine's provider first:
//!   `zcashlc_init_on_load` calls it right after logging is set up, and every path that can start
//!   a TLS client before that (a Tor runtime, a voting session) calls it again before it does, so
//!   that whichever runs first, the default is the engine's. A later install by any library is
//!   refused by rustls and ignored by its caller (they all use `install_default` and drop its
//!   result), so no call here or there panics. With both providers compiled in, rustls no longer
//!   picks a default by itself: a TLS client built from the default before any of these calls
//!   (Arti's runtime included) panics, which is why each path that creates one installs first.
//! - **Version 2 envelope.** The library builds one `EnvelopeV2Verifier` per network over the
//!   network's anti-rollback state ([`crate::ohttp_pq::configure_envelope_v2`]). The engine gets
//!   that same verifier ([`EngineEnvelopeV2::install`], through
//!   [`crate::ohttp_pq::hand_off_to_engine`]: once the app's configuration is accepted, and again
//!   before every engine use), so that the process has one verifier, one SLH-DSA verification
//!   budget and one in-memory view of the state per network, whichever layer fetches the envelope.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zodl_ohttp_client::{CompiledFloors, EnvelopeV2Verifier, Network};

/// Installs the engine's rustls provider (aws-lc-rs, X25519MLKEM768 first) as the process-wide
/// default unless one is installed already, and returns which provider is the default. The first
/// call in the process decides and logs the outcome; every call returns the same answer, from any
/// thread.
pub(crate) fn install_tls_provider() -> slipstream_core::tls::ProcessDefault {
    slipstream_core::tls::install_default_crypto_provider()
}

/// Why a version 2 verifier was not handed to the engine. Names the rule, never a value.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub(crate) enum HandOffError {
    /// The verifier is of another network than the one it was to be installed for.
    #[error("OHTTP version 2 settings: the verifier must be of the network it is installed for")]
    OtherNetwork,
    /// The floors are not the ones the verifier's anti-rollback state was built with.
    #[error(
        "OHTTP version 2 settings: the floors must be the ones the verifier's anti-rollback state \
         was built with"
    )]
    OtherFloors,
    /// The engine refused the installation (its error names the rule).
    #[error(transparent)]
    Refused(#[from] slipstream_core::ohttp::envelope_v2::SettingsError),
}

/// The engine's version 2 envelope installation, as the configuration code uses it: the engine
/// itself in the library, a recorder in the unit tests (the engine's installation is per process
/// and has no way back, see [`Slipstream`]).
pub(crate) trait EngineEnvelopeV2: Sync {
    /// Whether the engine has a version 2 installation for `network`.
    fn is_installed(&self, network: Network) -> bool;

    /// Installs `verifier`, built under `floors`, as `network`'s, replacing an earlier one. Engine
    /// clients created afterwards read the version 2 envelope only, through this verifier; those
    /// running keep what they started with. The error names the rule broken, never a value.
    fn install(
        &self,
        network: Network,
        verifier: Arc<EnvelopeV2Verifier>,
        floors: CompiledFloors,
    ) -> Result<(), HandOffError>;
}

/// The Slipstream engine of this process. Its installation cannot be taken back: a network the
/// engine reads the version 2 envelope of keeps it until the process ends.
pub(crate) struct Slipstream;

impl EngineEnvelopeV2 for Slipstream {
    fn is_installed(&self, network: Network) -> bool {
        slipstream_core::ohttp::envelope_v2::is_installed(network)
    }

    fn install(
        &self,
        network: Network,
        verifier: Arc<EnvelopeV2Verifier>,
        floors: CompiledFloors,
    ) -> Result<(), HandOffError> {
        slipstream_core::ohttp::envelope_v2::install_verifier(network, verifier, floors)?;
        Ok(())
    }
}

/// The engine the configuration code hands its verifiers to.
#[cfg(not(test))]
pub(crate) fn engine() -> &'static dyn EngineEnvelopeV2 {
    &Slipstream
}

/// The engine the configuration code hands its verifiers to: in the unit tests, the recorder of
/// the test's thread, so that a test that turns the version 2 envelope on changes neither the
/// engine of the test process nor another test.
#[cfg(test)]
pub(crate) fn engine() -> &'static dyn EngineEnvelopeV2 {
    &tests::Recorder
}

/// Whether the engine of this process has started a sync session. A version 2 installation made
/// after that applies from the engine's next session; the running one keeps its setup.
static SESSION_STARTED: AtomicBool = AtomicBool::new(false);

/// Records that an engine sync session starts.
pub(crate) fn session_starting() {
    SESSION_STARTED.store(true, Ordering::Relaxed);
}

/// Whether an engine sync session has started in this process.
pub(crate) fn session_started() -> bool {
    SESSION_STARTED.load(Ordering::Relaxed)
}

/// Checks that `verifier` can be installed as `network`'s under `floors`, as the engine checks it:
/// a verifier of that network whose anti-rollback state was built with those floors.
pub(crate) fn check_hand_off(
    network: Network,
    verifier: &EnvelopeV2Verifier,
    floors: CompiledFloors,
) -> Result<(), HandOffError> {
    // The engine's own checks (`envelope_v2::install_verifier`), made before anything changes.
    if verifier.network() != network {
        return Err(HandOffError::OtherNetwork);
    }
    if verifier.rollback().compiled() != floors {
        return Err(HandOffError::OtherFloors);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    thread_local! {
        /// The installations recorded on this thread: the network and the verifier's address.
        static INSTALLS: RefCell<Vec<(Network, usize)>> = const { RefCell::new(Vec::new()) };
        /// Whether the recorder answers as the engine does: an installation is kept for good.
        static KEEPS: Cell<bool> = const { Cell::new(false) };
    }

    /// The engine of the unit tests: it records the installations of its thread. It reports an
    /// installation as kept for good only after [`keep_installations`], so that the tests that
    /// turn the version 2 envelope off again keep working.
    pub(crate) struct Recorder;

    impl EngineEnvelopeV2 for Recorder {
        fn is_installed(&self, network: Network) -> bool {
            KEEPS.get() && INSTALLS.with(|i| i.borrow().iter().any(|(n, _)| *n == network))
        }

        fn install(
            &self,
            network: Network,
            verifier: Arc<EnvelopeV2Verifier>,
            floors: CompiledFloors,
        ) -> Result<(), HandOffError> {
            check_hand_off(network, &verifier, floors)?;
            let address = Arc::as_ptr(&verifier) as usize;
            INSTALLS.with(|i| i.borrow_mut().push((network, address)));
            Ok(())
        }
    }

    /// From now on, this thread's recorder keeps its installations as the engine does.
    pub(crate) fn keep_installations() {
        KEEPS.set(true);
    }

    /// The installations recorded on this thread, oldest first.
    pub(crate) fn installs() -> Vec<(Network, usize)> {
        INSTALLS.with(|i| i.borrow().clone())
    }

    #[test]
    fn the_library_load_installs_the_engine_provider_first() {
        crate::ohttp_weights_v2::tests::isolated(
            "ohttp_engine::tests::the_library_load_installs_the_engine_provider_first",
            the_library_load_installs_the_engine_provider_first_in_isolation,
        );
    }

    fn the_library_load_installs_the_engine_provider_first_in_isolation() {
        use rustls::{NamedGroup, crypto::CryptoProvider};
        use slipstream_core::tls::ProcessDefault;
        assert!(CryptoProvider::get_default().is_none());
        unsafe { crate::zcashlc_init_on_load(c"info".as_ptr()) };
        let installed = CryptoProvider::get_default().expect("a default provider");
        assert_eq!(
            installed.kx_groups.first().map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768),
            "the hybrid key exchange is offered first"
        );
        // What the Tor client and the voting crate do when they start: their ring install is
        // refused (they ignore the result), the engine's provider stays.
        assert!(
            rustls::crypto::ring::default_provider()
                .install_default()
                .is_err()
        );
        assert_eq!(install_tls_provider(), ProcessDefault::Slipstream);
        assert!(std::ptr::eq(
            CryptoProvider::get_default().unwrap().as_ref(),
            installed.as_ref()
        ));
    }

    #[test]
    fn a_provider_installed_before_stays_and_is_reported() {
        crate::ohttp_weights_v2::tests::isolated(
            "ohttp_engine::tests::a_provider_installed_before_stays_and_is_reported",
            a_provider_installed_before_stays_and_is_reported_in_isolation,
        );
    }

    fn a_provider_installed_before_stays_and_is_reported_in_isolation() {
        use slipstream_core::tls::ProcessDefault;
        // A Tor runtime created before the library load, on a host that installed nothing.
        rustls::crypto::ring::default_provider()
            .install_default()
            .unwrap();
        assert_eq!(
            install_tls_provider(),
            ProcessDefault::Other {
                post_quantum: false
            }
        );
    }
}
