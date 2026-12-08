// The cost on devices of verifying a version 2 envelope (Ed25519 + SLH-DSA-SHA2-256s) and of its
// first acceptance (the anti-rollback state read from and written to its file). Benchmark builds
// (feature `device-benchmarks`) and the tests only: nothing here is used by the request path.
//
// The envelope is a synthetic one signed once with test keys (testnet, 31,709 bytes, the size of
// a real one: signing generation 1, key-set generation 1, floor pq1, configs = one X25519 key and
// one 0x0051 key), checked at a fixed time inside its validity, so the result does not depend on
// the network or the clock.

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use zodl_ohttp_client::{
    AntiRollback, CompiledFloors, EnvelopeV2Keys, EnvelopeV2Verifier, FileRollbackStorage, Network,
    PqFloor, Suite, SuiteKeyConfig, bench_open_envelope_v2,
};

/// The envelope (testnet, issued for the slot starting at `NOT_BEFORE`).
pub const ENVELOPE: &[u8] = include_bytes!("fixtures/ohttp_envelope_v2_synthetic.bin");
/// Its signing key pair, generation 1: the public keys of the test seeds (Ed25519 `[0x31; 32]`,
/// SLH-DSA-SHA2-256s `[0x41; 32]`, `[0x42; 32]`, `[0x43; 32]`).
pub const ED25519_KEY: &str =
    "ed25519:1:48075a597e721a156e2e0799de5cc0c5324dc6e7eaf1cdd46250868ec53215dd";
pub const SLH_DSA_KEY: &str = "slh-dsa-sha2-256s:1:4343434343434343434343434343434343434343434343434343434343434343895e6b3eb450c594fe10324639a4aa5d184a831b59659983e533169611643161";
/// Start of its validity (Unix seconds).
pub const NOT_BEFORE: u64 = 1_796_529_300;
/// The time it is checked at, inside its validity (the time it was signed at).
pub const NOW: u64 = 1_796_532_960;

/// Number of values `run` returns.
pub const VALUES: usize = 16;

/// Why the benchmark could not run: the step that failed.
#[derive(Debug)]
#[non_exhaustive]
pub enum EnvelopeBenchError {
    /// The scratch directory could not be created.
    ScratchDirectory,
    /// The benchmark's signing keys were refused.
    Keys,
    /// The verifier could not be built.
    Verifier,
    /// The envelope was not accepted.
    Accept(zodl_ohttp_client::Error),
    /// No key could be selected from the accepted envelope.
    Select,
    /// The key selected is not the hybrid one.
    HybridKeyNotSelected,
    /// The envelope's signatures did not verify.
    NotVerified,
}

impl std::fmt::Display for EnvelopeBenchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("envelope benchmark: ")?;
        match self {
            Self::ScratchDirectory => f.write_str("scratch directory"),
            Self::Keys => f.write_str("keys"),
            Self::Verifier => f.write_str("verifier"),
            Self::Accept(error) => write!(f, "accept: {error}"),
            Self::Select => f.write_str("select"),
            Self::HybridKeyNotSelected => f.write_str("the hybrid key was not selected"),
            Self::NotVerified => f.write_str("the envelope did not verify"),
        }
    }
}

impl std::error::Error for EnvelopeBenchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Accept(error) => Some(error),
            _ => None,
        }
    }
}

/// One first acceptance as an app does it at a cold start without a cached envelope: the keys
/// parsed, the state machine over the state file `file` built, the envelope verified (both
/// signatures) and accepted (the state read, then written: temporary file, fsync, rename,
/// directory sync), and the key selected under the effective floor.
fn accept_once(file: &Path) -> Result<(), EnvelopeBenchError> {
    let keys =
        EnvelopeV2Keys::new(&[(ED25519_KEY, SLH_DSA_KEY)]).map_err(|_| EnvelopeBenchError::Keys)?;
    let rollback = AntiRollback::new(
        Network::Testnet,
        CompiledFloors::new(PqFloor::Pq1, 1),
        Box::new(FileRollbackStorage::new(file)),
    );
    let verifier = EnvelopeV2Verifier::new(Network::Testnet, keys, Arc::new(rollback))
        .map_err(|_| EnvelopeBenchError::Verifier)?;
    let accepted = verifier
        .accept(ENVELOPE, NOW)
        .map_err(EnvelopeBenchError::Accept)?;
    let key = SuiteKeyConfig::select(accepted.configs(), accepted.floor())
        .map_err(|_| EnvelopeBenchError::Select)?;
    if key.suite() != Suite::MlKem1024P384HkdfSha384Aes256Gcm {
        return Err(EnvelopeBenchError::HybridKeyNotSelected);
    }
    Ok(())
}

fn elapsed_ns(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// p50, p95, p99 and max, nearest rank.
fn stats(mut samples: Vec<u64>) -> [u64; 4] {
    samples.sort_unstable();
    let at = |p: usize| samples[((samples.len() * p).div_ceil(100)).saturating_sub(1)];
    [at(50), at(95), at(99), *samples.last().unwrap_or(&0)]
}

/// Runs the benchmark with scratch files under `dir` (created if missing; app-private, emptied
/// of this benchmark's files afterwards). Nanoseconds:
/// `[first acceptance of the process, verify p50, p95, p99, max, cold acceptance p50, p95, p99,
/// max, restart acceptance p50, p95, p99, max, envelope bytes, verify iterations, acceptance
/// iterations]`.
/// - first acceptance: the very first `accept_once` in the process (code and tables not yet
///   touched: what a real cold start pays), with no state file;
/// - verify: `verify_iterations` openings of the envelope, both signatures verified;
/// - cold acceptance: `accept_iterations` times `accept_once` with no state file (first run of
///   an app with version 2 on, or after its state was cleared);
/// - restart acceptance: `accept_iterations` times `accept_once` over the state file the previous
///   acceptance of the same envelope left (an app start with no cached envelope).
pub fn run(
    dir: &Path,
    verify_iterations: usize,
    accept_iterations: usize,
) -> Result<[u64; VALUES], EnvelopeBenchError> {
    let verify_iterations = verify_iterations.clamp(1, 10_000);
    let accept_iterations = accept_iterations.clamp(1, 1_000);
    let work = dir.join("ohttp-envelope-bench");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|_| EnvelopeBenchError::ScratchDirectory)?;
    let result = run_in(&work, verify_iterations, accept_iterations);
    let _ = std::fs::remove_dir_all(&work);
    result
}

fn run_in(
    work: &Path,
    verify_iterations: usize,
    accept_iterations: usize,
) -> Result<[u64; VALUES], EnvelopeBenchError> {
    let first_file = work.join("first.bin");
    let start = Instant::now();
    accept_once(&first_file)?;
    let first = elapsed_ns(start);

    let keys =
        EnvelopeV2Keys::new(&[(ED25519_KEY, SLH_DSA_KEY)]).map_err(|_| EnvelopeBenchError::Keys)?;
    let mut verify = Vec::with_capacity(verify_iterations);
    for _ in 0..verify_iterations {
        let start = Instant::now();
        let ok = bench_open_envelope_v2(ENVELOPE, &keys, Network::Testnet, NOW);
        verify.push(elapsed_ns(start));
        if !ok {
            return Err(EnvelopeBenchError::NotVerified);
        }
    }

    let mut cold = Vec::with_capacity(accept_iterations);
    for i in 0..accept_iterations {
        let file = work.join(format!("cold-{i}.bin"));
        let start = Instant::now();
        accept_once(&file)?;
        cold.push(elapsed_ns(start));
        let _ = std::fs::remove_file(&file);
        let _ = std::fs::remove_file(work.join(format!("cold-{i}.bin.lock")));
    }

    let state = work.join("restart.bin");
    accept_once(&state)?;
    let mut restart = Vec::with_capacity(accept_iterations);
    for _ in 0..accept_iterations {
        let start = Instant::now();
        accept_once(&state)?;
        restart.push(elapsed_ns(start));
    }

    let [v50, v95, v99, vmax] = stats(verify);
    let [c50, c95, c99, cmax] = stats(cold);
    let [r50, r95, r99, rmax] = stats(restart);
    Ok([
        first,
        v50,
        v95,
        v99,
        vmax,
        c50,
        c95,
        c99,
        cmax,
        r50,
        r95,
        r99,
        rmax,
        // Lossless (all three): `usize` is at most 64 bits on every target.
        ENVELOPE.len() as u64,
        verify_iterations as u64,
        accept_iterations as u64,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_benchmark_runs_over_the_synthetic_envelope() {
        let dir = std::env::temp_dir().join(format!("ohttp-envelope-bench-{}", std::process::id()));
        let values = run(&dir, 2, 2).expect("the benchmark runs");
        assert_eq!(values.len(), VALUES);
        assert_eq!(values[13], ENVELOPE.len() as u64);
        assert_eq!((values[14], values[15]), (2, 2));
        // Checked inside its validity.
        let checked_at = NOW;
        assert!(checked_at > NOT_BEFORE);
        assert!(!dir.join("ohttp-envelope-bench").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
