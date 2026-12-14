//! Post-quantum OHTTP on the client: the hybrid suite, the pool of prepared sender contexts and
//! the version 2 key-configuration envelope (`zodl-ohttp-client`).
//!
//! - **Suite selection.** A verified key document is read with `SuiteKeyConfig::select_with`:
//!   the hybrid suite MLKEM1024-P384 (`0x0051`, HKDF-SHA384, AES-256-GCM) when the document lists
//!   it, else the classic suite, chosen exactly as before (a document without a hybrid entry is
//!   read by the classic rules, the same key). The key crosses the native boundary as
//!   `SuiteKeyConfig::to_bytes` (33 bytes classic, unchanged; `HYBRID_KEY_BYTES` hybrid). The
//!   network's post-quantum floor is kept with the key ([`register_key`]) and checked before
//!   every sealing; each request keeps the suite of its first sealing across its attempts
//!   (`SuitePin`, passed over the boundary as the suite's KEM id, [`pin_from_code`]).
//! - **Sender-context pool.** Nearly all of a hybrid sealing is the KEM, which does not depend on
//!   the request. [`SenderPool`] keeps up to [`POOL_CAPACITY`] contexts per network, prepared
//!   ahead of the requests on low-priority background threads (`prepare_chunked_request_for`),
//!   so that a request seals with AEAD alone. It fills after [`SenderPool::warm`] (app
//!   foreground, sync start) and refills only when a request asks it for one. A context is single use,
//!   dropped when the network's key changes, after [`POOL_TTL`], or with [`SenderPool::clear`]
//!   (app background); it is never persisted and
//!   never leaves the process. With no context ready the request is sealed inline with the
//!   checked sealing, never an unchecked one. Classic keys are not pooled (their sealing is as
//!   cheap as an AEAD and stays byte for byte as before). [`SenderPool::stats`] counts hits,
//!   misses and discards; nothing about a request is recorded.
//! - **Version 2 envelope** (off unless the app configures it, [`configure_envelope_v2`]): a
//!   network with version 2 keys fetches `/ohttp-configs/signed/v2` only, accepts an envelope only
//!   through `EnvelopeV2Verifier` (Ed25519 and SLH-DSA-SHA2-256s with the configured pair of its
//!   signing generation, then the anti-rollback state, persisted first) and seals under the
//!   higher of the configured floor (`pq_floor`) and the floor the envelope signs: with `pq1`
//!   only the hybrid suite, never classic. Its anti-rollback state is a
//!   file per network in the app-private directory the app passes (`FileRollbackStorage`: a
//!   compare-and-swap under a file lock, written to a temporary file, synced and renamed). The
//!   version 1 envelope, from the relay or DNS, is refused for such a network.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

#[cfg(any(test, feature = "device-benchmarks"))]
use std::time::Instant;

use zodl_ohttp_client::{
    AntiRollback, ChunkedResponseOpener, CompiledFloors, ENVELOPE_V2_VERIFICATION_WINDOW,
    EnvelopeV2Keys, EnvelopeV2Manifest, EnvelopeV2Verifier, Error, FileRollbackStorage,
    KeySelection, Network, OhttpConfig, PqFloor, PreparedChunkedRequest, RollbackError, Suite,
    SuiteKeyConfig, SuitePin, encapsulate_chunked_request_checked, envelope_v2_manifest_name,
    prepare_chunked_request_for,
};

use crate::ohttp_weights_v2::{PqWeightsKey, WeightsV2Setting};

/// The KEM id passed for a request not sealed yet (no suite pinned).
pub(crate) const SUITE_UNPINNED: u16 = 0;

/// How many prepared contexts the pool keeps per network.
pub(crate) const POOL_CAPACITY: usize = 16;

/// How long a prepared context is kept: one older than this is dropped unused (a key change
/// drops them at once).
pub(crate) const POOL_TTL: Duration = Duration::from_secs(5 * 60);

/// The most threads one refill prepares contexts on.
const MAX_REFILL_THREADS: usize = 4;

/// A device of at most this many cores is a small one: a refill takes fewer threads on it.
const SMALL_DEVICE_CORES: usize = 4;

/// The most threads one refill prepares contexts on, on a small device.
const SMALL_DEVICE_REFILL_THREADS: usize = 2;

/// The nice value of a refill thread on Linux (the tests): below the default (0), above the
/// lowest (19).
#[cfg(target_os = "linux")]
const REFILL_NICE: libc::c_int = 10;

/// The KEM id of `suite`, how a suite crosses the native boundary.
pub(crate) fn suite_code(suite: Suite) -> u16 {
    suite.kem_id()
}

/// The pin of a request whose earlier attempts were sealed under the suite of KEM id `code`
/// ([`SUITE_UNPINNED`]: none were).
pub(crate) fn pin_from_code(code: u16) -> Result<SuitePin, Error> {
    if code == SUITE_UNPINNED {
        return Ok(SuitePin::new());
    }
    Suite::PREFERENCE
        .into_iter()
        .find(|suite| suite.kem_id() == code)
        .map(|suite| SuitePin::from_suite(Some(suite)))
        .ok_or(Error::Setup {
            what: "pinned suite",
            rule: "must be 0 or the KEM id of a suite this client speaks",
        })
}

fn slot(network: Network) -> usize {
    match network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
    }
}

// --- The verified keys -------------------------------------------------------------------------

/// A network's key as it was last verified, with the floor it was verified under.
#[derive(Clone)]
struct RegisteredKey {
    config: SuiteKeyConfig,
    floor: PqFloor,
}

static KEYS: Mutex<[Option<RegisteredKey>; 2]> = Mutex::new([None, None]);

/// Per network (mainnet, testnet): the highest floor a version 2 envelope accepted in this
/// process signed, whatever the envelope was accepted for (a key fetch, or a lookup of the relay
/// weights object alone, whose key is not registered). A key in use is held to it too, so a
/// floor that a newer envelope raised reaches a key verified before it. Reset with the
/// network's key when its configuration changes.
static SIGNED_FLOORS: Mutex<[PqFloor; 2]> = Mutex::new([PqFloor::None, PqFloor::None]);

/// Raises `network`'s signed floor to `floor` (never lowers it).
fn raise_signed_floor(network: Network, floor: PqFloor) {
    // `slot` is 0 or 1 (one per network), the length of the array.
    let mut floors = SIGNED_FLOORS.lock().unwrap_or_else(PoisonError::into_inner);
    floors[slot(network)] = floors[slot(network)].max(floor);
}

/// Moves on with every configuration installed (the base configuration or the post-quantum
/// settings): a key verified under an earlier configuration is not registered
/// ([`register_key_at`]).
static CONFIG_EPOCH: AtomicU64 = AtomicU64::new(0);

/// The configuration epoch now: read it before the configuration a key is verified under.
pub(crate) fn config_epoch() -> u64 {
    CONFIG_EPOCH.load(Ordering::Acquire)
}

/// A new configuration is being installed.
pub(crate) fn bump_config_epoch() {
    CONFIG_EPOCH.fetch_add(1, Ordering::AcqRel);
}

/// The configuration a verified key document offers under `floor`: `SuiteKeyConfig::select_with`.
pub(crate) fn select_key(
    document: &[u8],
    selection: &KeySelection,
    floor: PqFloor,
) -> Result<SuiteKeyConfig, Error> {
    SuiteKeyConfig::select_with(document, selection, floor)
}

/// Records `config` as `network`'s verified key under `floor`, verified under the configuration
/// of `epoch` ([`config_epoch`]): the pool drops the contexts of the network's previous key and,
/// for a hybrid key, prepares new ones in the background. Nothing is registered when another
/// configuration was installed since (the key's floor may be that of the earlier one).
pub(crate) fn register_key_at(
    epoch: u64,
    network: Network,
    config: &SuiteKeyConfig,
    floor: PqFloor,
) -> Registration {
    // The pool's bucket is installed under the keys' lock, so that two registrations for one
    // network leave the key and the bucket of the same one (nothing takes the pool's lock and
    // then the keys').
    let fill = {
        let mut keys = KEYS.lock().unwrap_or_else(PoisonError::into_inner);
        if config_epoch() != epoch {
            return Registration::Superseded;
        }
        keys[slot(network)] = Some(RegisteredKey {
            config: config.clone(),
            floor,
        });
        POOL.install(network, config)
    };
    if fill == PoolBucket::Hybrid && POOL.is_warm() {
        POOL.request_refill();
    }
    Registration::Registered
}

/// Forgets `network`'s key (its configuration changed) and the contexts prepared for it.
fn forget_key(network: Network) {
    {
        // Both under the keys' lock, so that no sealing reads the key of one configuration with
        // the signed floor of another (`floor_for`).
        let mut keys = KEYS.lock().unwrap_or_else(PoisonError::into_inner);
        keys[slot(network)] = None;
        SIGNED_FLOORS.lock().unwrap_or_else(PoisonError::into_inner)[slot(network)] = PqFloor::None;
    }
    POOL.remove(network);
}

/// The floor a sealing to `config` is held to: the floor of the network whose verified key it is.
/// For a key that is not a network's registered one (rotated out while a transport still holds
/// it, say):
/// - of a known `network` without the version 2 envelope: that network's own floor, the higher
///   of its configured floor and the floor its registered key was verified under;
/// - of a known `network` with the version 2 envelope: `pq1` (fail closed);
/// - of no known network: `pq1` as soon as any network requires the version 2 envelope or has
///   a floor (fail closed), else none.
pub(crate) fn floor_for(config: &SuiteKeyConfig, network: Option<Network>) -> PqFloor {
    // The lock on the keys is released before the version 2 settings are read: their writer
    // (`configure_envelope_v2`) takes the keys' lock while it holds theirs.
    let (registered, of_network) = {
        let keys = KEYS.lock().unwrap_or_else(PoisonError::into_inner);
        // The signed floors are read under the keys' lock (always in this order, as
        // `forget_key` resets them), so that a key and its network's signed floor are those of
        // one configuration.
        let signed = SIGNED_FLOORS.lock().unwrap_or_else(PoisonError::into_inner);
        // A registered key is held to the floor it was verified under and to any higher floor
        // an envelope of its network signed since. `i` is 0 or 1, an index of both arrays.
        let held = |i: usize| {
            keys[i]
                .as_ref()
                .filter(|k| k.config == *config)
                .map(|k| k.floor.max(signed[i]))
        };
        // The registration of the network the caller names, when the key is that network's;
        // else the strictest of the networks the key is registered for (one key may be both
        // networks').
        let registered = network
            .and_then(|n| held(slot(n)))
            .or_else(|| (0..keys.len()).filter_map(held).max());
        (
            registered,
            network.and_then(|n| keys[slot(n)].as_ref().map(|k| k.floor)),
        )
    };
    if let Some(floor) = registered {
        return floor;
    }
    match network {
        Some(network) if envelope_v2(network).is_none() => {
            pq_floor(network).max(of_network.unwrap_or(PqFloor::None))
        }
        Some(_) => PqFloor::Pq1,
        None => {
            if envelope_v2_any()
                || FLOORS
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .iter()
                    .any(|f| *f > PqFloor::None)
            {
                PqFloor::Pq1
            } else {
                PqFloor::None
            }
        }
    }
}

/// Whether the classic suite may seal a request held to `floor` and pinned by `pin`: the same
/// checks as the crate's checked sealing, before the classic path seals as it always did. Pins
/// the classic suite.
pub(crate) fn admit_classic(floor: PqFloor, pin: &mut SuitePin) -> Result<(), Error> {
    let classic = Suite::X25519HkdfSha256Aes128Gcm;
    if !floor.admits(classic) {
        return Err(Error::KeyConfig(format!(
            "the {classic} suite is below the post-quantum floor {floor}"
        )));
    }
    pin.pin(classic)
}

/// Seals the Binary HTTP request `bhttp` (encoded for `config`'s suite) to `config` under
/// `floor` and `pin`, with a prepared context of the pool when one is ready (the pool then refills
/// in the background), else inline with the checked sealing.
pub(crate) fn seal(
    config: &SuiteKeyConfig,
    floor: PqFloor,
    pin: &mut SuitePin,
    bhttp: &[u8],
) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
    seal_with(&POOL, config, floor, pin, bhttp)
}

fn seal_with(
    pool: &'static SenderPool,
    config: &SuiteKeyConfig,
    floor: PqFloor,
    pin: &mut SuitePin,
    bhttp: &[u8],
) -> Result<(Vec<u8>, ChunkedResponseOpener), Error> {
    let prepared = pool.take(config);
    // Refilled only when a request asked the pool for a context (a hit, or a miss: its contexts
    // may all have expired since the last one): an idle pool prepares nothing.
    if pool.is_warm() {
        pool.request_refill();
    }
    match prepared {
        // A refusal (the floor, the pin) is final: the inline sealing would refuse it the same.
        Some(prepared) => prepared.seal_for(config, floor, pin, bhttp),
        None => encapsulate_chunked_request_checked(config, floor, pin, bhttp),
    }
}

// --- The sender-context pool -------------------------------------------------------------------

/// The process-wide pool of prepared sender contexts.
pub(crate) static POOL: SenderPool = SenderPool::new(&SystemPoolHost, POOL_CAPACITY, POOL_TTL);

/// The prepared contexts of one network's key.
struct Bucket {
    config: SuiteKeyConfig,
    /// Changes with every key installed, so that a context prepared for an earlier key is never
    /// added to a later one's bucket.
    epoch: u64,
    /// The contexts, oldest first, each with the wall-clock time it was prepared at.
    contexts: VecDeque<(PreparedChunkedRequest, SystemTime)>,
}

/// What the pool did since the process started. Counts only: nothing about a request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PoolStats {
    /// Sealings that used a prepared context.
    pub(crate) hits: u64,
    /// Hybrid sealings that found no context ready and sealed inline.
    pub(crate) misses: u64,
    /// Contexts prepared and added to the pool.
    pub(crate) prepared: u64,
    /// Contexts dropped unused because they were older than the pool's limit (by the monotonic
    /// clock or by the wall clock, which also counts the time the device was suspended).
    pub(crate) expired: u64,
    /// Contexts dropped unused because the key changed, the pool was cleared or was full.
    pub(crate) discarded: u64,
    /// Preparations that failed (the random source), and fill threads that could not be
    /// started.
    pub(crate) prepare_failures: u64,
    /// Contexts ready now.
    pub(crate) ready: u64,
}

/// Whether a network has a bucket of prepared contexts once its key is installed
/// ([`SenderPool::install`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PoolBucket {
    /// A hybrid key: the network has a bucket to fill.
    Hybrid,
    /// A classic key: no bucket.
    None,
}

/// What became of a prepared context handed to the pool ([`SenderPool::put`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Put {
    /// It is in its bucket.
    Added,
    /// It was dropped: the key changed, the pool was cleared, or the bucket is full.
    Refused,
}

/// Whether an accepted version 2 envelope gave a relay weights object that was taken (or is the
/// one held).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WeightsObject {
    /// It gave one that is in force now.
    Supplied,
    /// It carried none, or one that was refused, or the network reads none.
    NotSupplied,
}

/// Whether a verified key was recorded as its network's ([`register_key_at`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Registration {
    /// It is the network's key now.
    Registered,
    /// Another configuration was installed since the key's fetch began: nothing was recorded.
    Superseded,
}

/// Clears the refill flag when the refill thread unwinds. On its normal ways out the thread has
/// given the flag up already, or another refill holds it.
struct ReleaseOnPanic<'a>(&'a AtomicBool);

impl Drop for ReleaseOnPanic<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.store(false, Ordering::SeqCst);
        }
    }
}

/// A pool of single-use prepared sender contexts, per network, for the hybrid suite.
pub(crate) struct SenderPool {
    capacity: usize,
    ttl: Duration,
    buckets: Mutex<[Option<Bucket>; 2]>,
    epochs: AtomicU64,
    refilling: AtomicBool,
    /// The device: the wall clock the contexts' lifetime is counted on, and the threads of a
    /// refill. Given in [`SenderPool::new`].
    host: &'static dyn PoolHost,
    /// Whether the pool may fill: set by [`SenderPool::warm`], cleared by [`SenderPool::clear`].
    warm: AtomicBool,
    /// How many times the pool was cleared. A refill notes it before it checks [`Self::warm`], and
    /// nothing it prepares is added once the count has moved on.
    clears: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    prepared: AtomicU64,
    expired: AtomicU64,
    discarded: AtomicU64,
    prepare_failures: AtomicU64,
}

impl SenderPool {
    /// An empty pool of `capacity` contexts per network, each kept at most `ttl`, on the device
    /// `host`.
    pub(crate) const fn new(host: &'static dyn PoolHost, capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity,
            ttl,
            buckets: Mutex::new([None, None]),
            epochs: AtomicU64::new(0),
            refilling: AtomicBool::new(false),
            host,
            warm: AtomicBool::new(false),
            clears: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            prepared: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            discarded: AtomicU64::new(0),
            prepare_failures: AtomicU64::new(0),
        }
    }

    fn buckets(&self) -> std::sync::MutexGuard<'_, [Option<Bucket>; 2]> {
        self.buckets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn count(counter: &AtomicU64, n: usize) {
        // Lossless: `usize` is at most 64 bits on every target.
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// Whether a context prepared at `at` (wall clock) is past the limit: by its own monotonic
    /// age, or by the wall clock, which goes on while the device is suspended (a wall clock that
    /// went back counts as past the limit).
    fn expired(&self, prepared: &PreparedChunkedRequest, at: SystemTime) -> bool {
        prepared.age() > self.ttl
            || self
                .host
                .now()
                .duration_since(at)
                .map_or(true, |age| age > self.ttl)
    }

    /// Drops the contexts past the limit from every bucket. Expiry is lazy: it runs when a
    /// context is taken, before a refill, and at [`SenderPool::clear`] and [`SenderPool::stats`].
    fn purge_expired(&self, buckets: &mut [Option<Bucket>; 2]) {
        for bucket in buckets.iter_mut().flatten() {
            let before = bucket.contexts.len();
            bucket.contexts.retain(|(p, at)| !self.expired(p, *at));
            Self::count(&self.expired, before - bucket.contexts.len());
        }
    }

    /// Makes `config` the key of `network`'s bucket: the contexts of another key are dropped. A
    /// classic key has no bucket.
    pub(crate) fn install(&self, network: Network, config: &SuiteKeyConfig) -> PoolBucket {
        let mut buckets = self.buckets();
        let bucket = &mut buckets[slot(network)];
        if config.suite() == Suite::X25519HkdfSha256Aes128Gcm {
            if let Some(old) = bucket.take() {
                Self::count(&self.discarded, old.contexts.len());
            }
            return PoolBucket::None;
        }
        if bucket.as_ref().is_some_and(|b| b.config == *config) {
            return PoolBucket::Hybrid;
        }
        if let Some(old) = bucket.take() {
            Self::count(&self.discarded, old.contexts.len());
        }
        *bucket = Some(Bucket {
            config: config.clone(),
            epoch: self.epochs.fetch_add(1, Ordering::Relaxed) + 1,
            contexts: VecDeque::with_capacity(self.capacity),
        });
        PoolBucket::Hybrid
    }

    /// Drops `network`'s bucket and its contexts.
    pub(crate) fn remove(&self, network: Network) {
        if let Some(old) = self.buckets()[slot(network)].take() {
            Self::count(&self.discarded, old.contexts.len());
        }
    }

    /// Drops every prepared context (the keys stay) and stops refilling until the next
    /// [`SenderPool::warm`]: when the app goes to the background, and before the process's memory
    /// may be copied.
    ///
    /// The count of clears moves on (and each bucket gets a new epoch), so that a context prepared
    /// by a refill running now, or requested before this call and not started yet, is dropped,
    /// not added, and the refill stops at its next context.
    pub(crate) fn clear(&self) {
        self.warm.store(false, Ordering::SeqCst);
        let mut buckets = self.buckets();
        self.clears.fetch_add(1, Ordering::AcqRel);
        self.purge_expired(&mut buckets);
        for bucket in buckets.iter_mut().flatten() {
            Self::count(&self.discarded, bucket.contexts.len());
            bucket.contexts.clear();
            bucket.epoch = self.epochs.fetch_add(1, Ordering::Relaxed) + 1;
        }
    }

    /// A ready context for `config`, the oldest first; contexts past the limit are dropped on the
    /// way. `None` (a miss) when there is none.
    pub(crate) fn take(&self, config: &SuiteKeyConfig) -> Option<PreparedChunkedRequest> {
        let mut buckets = self.buckets();
        let found = buckets
            .iter_mut()
            .flatten()
            .find(|bucket| bucket.config == *config);
        if let Some(bucket) = found {
            while let Some((prepared, at)) = bucket.contexts.pop_front() {
                if self.expired(&prepared, at) || !prepared.is_for(config) {
                    Self::count(&self.expired, 1);
                    continue;
                }
                Self::count(&self.hits, 1);
                return Some(prepared);
            }
        }
        Self::count(&self.misses, 1);
        None
    }

    /// The contexts to prepare: per bucket its slot, epoch, key and how many are missing (the
    /// expired ones dropped first).
    fn wanted(&self) -> Vec<(usize, u64, SuiteKeyConfig, usize)> {
        let mut buckets = self.buckets();
        self.purge_expired(&mut buckets);
        let mut wanted = Vec::new();
        for (index, bucket) in buckets.iter_mut().enumerate() {
            let Some(bucket) = bucket else { continue };
            let missing = self.capacity.saturating_sub(bucket.contexts.len());
            if missing > 0 {
                wanted.push((index, bucket.epoch, bucket.config.clone(), missing));
            }
        }
        wanted
    }

    /// Adds `prepared` to the bucket of `index` if the pool was not cleared since `cleared` (the
    /// count of clears its refill noted), the bucket still holds the key of `epoch` and has room;
    /// else drops it.
    fn put(&self, index: usize, epoch: u64, cleared: u64, prepared: PreparedChunkedRequest) -> Put {
        let mut buckets = self.buckets();
        // Read under the lock `clear` counts under: a clear is either seen here, or empties the
        // bucket after this context went in.
        let current = self.clears.load(Ordering::Acquire) == cleared;
        match &mut buckets[index] {
            Some(bucket)
                if current && bucket.epoch == epoch && bucket.contexts.len() < self.capacity =>
            {
                bucket.contexts.push_back((prepared, self.host.now()));
                Self::count(&self.prepared, 1);
                Put::Added
            }
            _ => {
                Self::count(&self.discarded, 1);
                Put::Refused
            }
        }
    }

    /// Fills every bucket up to the capacity, on up to `cores - 1` threads (at least one) of low
    /// priority. Returns how many contexts were added, and whether one was refused (the key
    /// changed or the pool was cleared since the jobs were drawn up; the threads then stop).
    /// Blocks until done. For a refill that noted the count of clears `cleared` before it was
    /// allowed to run: once the pool was cleared after that, nothing is added.
    fn fill_since(&self, cleared: u64) -> (usize, bool) {
        let jobs: Vec<(usize, u64, SuiteKeyConfig)> = self
            .wanted()
            .into_iter()
            .flat_map(|(index, epoch, config, missing)| {
                std::iter::repeat_n((index, epoch, config), missing)
            })
            .collect();
        if jobs.is_empty() {
            return (0, false);
        }
        let threads = refill_threads_for(self.host.cores()).min(jobs.len());
        let jobs = Mutex::new(jobs);
        let done = AtomicU64::new(0);
        let refused = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..threads {
                // A thread the system cannot start is passed over (`Scope::spawn` would panic):
                // the others, or the next refill, prepare what is missing.
                let work = || {
                    self.host.lower_priority();
                    loop {
                        let job = jobs.lock().unwrap_or_else(PoisonError::into_inner).pop();
                        let Some((index, epoch, config)) = job else {
                            break;
                        };
                        match prepare_chunked_request_for(&config) {
                            Ok(prepared) => {
                                // Refused: the key changed or the pool was cleared since the
                                // jobs were drawn up; this thread stops.
                                if self.put(index, epoch, cleared, prepared) == Put::Added {
                                    done.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    refused.store(true, Ordering::Relaxed);
                                    break;
                                }
                            }
                            Err(_) => Self::count(&self.prepare_failures, 1),
                        }
                    }
                };
                if self.host.spawn_scoped(scope, Box::new(work)).is_err() {
                    Self::count(&self.prepare_failures, 1);
                }
            }
        });
        // Lossless: at most the pool capacity (16 per network) was counted.
        (done.into_inner() as usize, refused.into_inner())
    }

    /// [`SenderPool::fill_since`] now, for the tests: how many contexts were added.
    #[cfg(test)]
    pub(crate) fn fill(&self) -> usize {
        self.fill_since(self.clears.load(Ordering::Acquire)).0
    }

    /// Fills the pool on a background thread of low priority, unless a refill is running. Never
    /// blocks the caller.
    pub(crate) fn request_refill(&'static self) {
        // Noted before the pool is found warm: a clear after this point is seen by every `put`.
        let mut cleared = self.clears.load(Ordering::Acquire);
        if !self.is_warm()
            || self.wanted().is_empty()
            || self.refilling.swap(true, Ordering::SeqCst)
        {
            return;
        }
        let work = move || {
            // A panic on this thread (a fill thread's, raised again by its scope) must not
            // leave the flag set: no refill would ever run again.
            let _release = ReleaseOnPanic(&self.refilling);
            self.host.lower_priority();
            loop {
                let (prepared, refused) = self.fill_since(cleared);
                let stats = self.stats();
                tracing::debug!(
                    prepared,
                    ready = stats.ready,
                    hits = stats.hits,
                    misses = stats.misses,
                    "OHTTP sender pool refilled"
                );
                // The flag is given up and `warm` read in one total order with the
                // `warm` store and the flag's swap of a request made meanwhile (all four
                // sequentially consistent): either this thread sees the pool warm and goes
                // on, or that request sees the flag free and starts a refill.
                self.refilling.store(false, Ordering::SeqCst);
                // A request taken meanwhile found the refill running; go on unless the pool
                // is not warm, nothing is missing, nothing could be prepared, or another
                // refill took over. A round with a refused context (a key change, a clear)
                // says nothing about what can be prepared: the next round draws its jobs up
                // afresh. The count of clears is noted again first, as above.
                cleared = self.clears.load(Ordering::Acquire);
                if (prepared == 0 && !refused)
                    || !self.is_warm()
                    || self.wanted().is_empty()
                    || self.refilling.swap(true, Ordering::SeqCst)
                {
                    break;
                }
            }
        };
        if self.host.spawn("ohttp-pool", Box::new(work)).is_err() {
            self.refilling.store(false, Ordering::SeqCst);
        }
    }

    /// Lets the pool fill (when the app comes to the foreground or a sync starts) and fills it
    /// now for the hybrid keys already known, in the background. From then on it refills only
    /// when a request asks it for one, and when a new hybrid key arrives.
    pub(crate) fn warm(&'static self) {
        self.warm.store(true, Ordering::SeqCst);
        self.request_refill();
    }

    /// Whether [`SenderPool::warm`] was called since the last [`SenderPool::clear`].
    pub(crate) fn is_warm(&self) -> bool {
        self.warm.load(Ordering::SeqCst)
    }

    /// The counters, and how many contexts are ready now (the expired ones dropped first).
    pub(crate) fn stats(&self) -> PoolStats {
        let mut buckets = self.buckets();
        self.purge_expired(&mut buckets);
        let ready = buckets
            .iter()
            .flatten()
            // Lossless: `usize` is at most 64 bits on every target.
            .map(|bucket| bucket.contexts.len() as u64)
            .sum();
        drop(buckets);
        PoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            prepared: self.prepared.load(Ordering::Relaxed),
            expired: self.expired.load(Ordering::Relaxed),
            discarded: self.discarded.load(Ordering::Relaxed),
            prepare_failures: self.prepare_failures.load(Ordering::Relaxed),
            ready,
        }
    }
}

/// The threads of one refill on a device of `cores` cores: at most
/// [`SMALL_DEVICE_REFILL_THREADS`] up to [`SMALL_DEVICE_CORES`] cores, else at most
/// [`MAX_REFILL_THREADS`], and never more than `cores - 1` (at least 1): one core stays free
/// for the app.
pub(crate) fn refill_threads_for(cores: usize) -> usize {
    let cap = if cores <= SMALL_DEVICE_CORES {
        SMALL_DEVICE_REFILL_THREADS
    } else {
        MAX_REFILL_THREADS
    };
    cores.saturating_sub(1).clamp(1, cap)
}

/// The device as the pool needs it: its wall clock, its cores and its threads. A capability the
/// pool is built with ([`SystemPoolHost`] for the process's pool), so that the pool's own code
/// makes no system call.
pub(crate) trait PoolHost: Sync {
    /// The wall clock.
    fn now(&self) -> SystemTime;

    /// How many cores the device has (1 when it does not say).
    fn cores(&self) -> usize;

    /// Lowers the calling thread's scheduling priority, so that a refill never competes with
    /// the UI or the sync.
    fn lower_priority(&self);

    /// Starts the thread `name` on `work`. An error: the system could not start it.
    fn spawn(&self, name: &str, work: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()>;

    /// Starts a thread of `scope` on `work`. An error: the system could not start it.
    fn spawn_scoped<'scope>(
        &self,
        scope: &'scope std::thread::Scope<'scope, '_>,
        work: Box<dyn FnOnce() + Send + 'scope>,
    ) -> std::io::Result<()>;
}

/// The device the process runs on.
pub(crate) struct SystemPoolHost;

impl PoolHost for SystemPoolHost {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn cores(&self) -> usize {
        std::thread::available_parallelism().map_or(1, |n| n.get())
    }

    fn lower_priority(&self) {
        // Utility QoS on Apple platforms: below the UI and the sync, above background work.
        #[cfg(target_vendor = "apple")]
        // SAFETY: sets the calling thread's own QoS class; no memory is passed.
        unsafe {
            crate::darwin_qos::pthread_set_qos_class_self_np(
                crate::darwin_qos::QOS_CLASS_UTILITY,
                0,
            );
        }
        // On Linux (the tests) `setpriority` with `who` 0 sets the calling thread's nice value
        // only.
        #[cfg(target_os = "linux")]
        // SAFETY: a plain system call on the calling thread; no memory is passed.
        unsafe {
            libc::setpriority(libc::PRIO_PROCESS, 0, REFILL_NICE);
        }
    }

    fn spawn(&self, name: &str, work: Box<dyn FnOnce() + Send + 'static>) -> std::io::Result<()> {
        std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(work)
            .map(drop)
    }

    fn spawn_scoped<'scope>(
        &self,
        scope: &'scope std::thread::Scope<'scope, '_>,
        work: Box<dyn FnOnce() + Send + 'scope>,
    ) -> std::io::Result<()> {
        std::thread::Builder::new()
            .spawn_scoped(scope, work)
            .map(drop)
    }
}

// --- The version 2 envelope --------------------------------------------------------------------

/// A network's post-quantum settings as the app passes them (the field names of the app
/// configuration in brackets): the version 2 envelope's key pairs (`signing_pubkey_v2_ed25519`
/// `ed25519:<g>:<64 hex>` with `signing_pubkey_pq` `slh-dsa-sha2-256s:<g>:<128 hex>`, then
/// optionally the successor pair `signing_pubkey_v2_ed25519_next`, `signing_pubkey_pq_next`; none:
/// the version 1 envelope), the lowest signing generation the release accepts
/// (`min_signing_generation`), the release's post-quantum floor (`pq_floor`, `none` or `pq1`) and
/// (`pq1` only together with the version 2 envelope: [`configure_envelope_v2`] refuses it
/// otherwise) and the relay weights ML-DSA-87 key (`relay_weights_pubkey_pq`,
/// `ml-dsa-87:<g>:<5184 hex>`): with it, and with the version 2 envelope on, the network reads the
/// version 2 relay weights object a policy version 2 envelope carries (`ohttp_weights_v2`). A
/// malformed one is logged and left out (version 2 relay weights off), never an error.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EnvelopeV2Values {
    pub(crate) keys: Vec<String>,
    pub(crate) min_signing_generation: u64,
    pub(crate) pq_floor: PqFloor,
    pub(crate) relay_weights_pq_key: Option<PqWeightsKey>,
}

impl EnvelopeV2Values {
    /// The settings of one network out of the app configuration's text values (empty: not set).
    /// [`Error::Setup`] names the field and the rule, never a value.
    pub(crate) fn from_config(
        signing_pubkey_v2_ed25519: &str,
        signing_pubkey_pq: &str,
        signing_pubkey_v2_ed25519_next: &str,
        signing_pubkey_pq_next: &str,
        min_signing_generation: u64,
        pq_floor: &str,
        relay_weights_pubkey_pq: &str,
    ) -> Result<Self, Error> {
        let pair = |ed: &str, pq: &str, what: &'static str| match (ed.trim(), pq.trim()) {
            ("", "") => Ok(None),
            (ed, pq) if !ed.is_empty() && !pq.is_empty() => {
                Ok(Some([ed.to_ascii_lowercase(), pq.to_ascii_lowercase()]))
            }
            _ => Err(Error::Setup {
                what,
                rule: "must be given with its other half (ed25519 and slh-dsa-sha2-256s) or not at all",
            }),
        };
        let current = pair(
            signing_pubkey_v2_ed25519,
            signing_pubkey_pq,
            "signing_pubkey_v2_ed25519 / signing_pubkey_pq",
        )?;
        let next = pair(
            signing_pubkey_v2_ed25519_next,
            signing_pubkey_pq_next,
            "signing_pubkey_v2_ed25519_next / signing_pubkey_pq_next",
        )?;
        let keys = match (current, next) {
            (None, None) => Vec::new(),
            (Some(current), None) => current.to_vec(),
            (Some(current), Some(next)) => [current, next].concat(),
            (None, Some(_)) => {
                return Err(Error::Setup {
                    what: "signing_pubkey_v2_ed25519_next",
                    rule: "needs the current pair (signing_pubkey_v2_ed25519, signing_pubkey_pq)",
                });
            }
        };
        let pq_floor = match pq_floor.trim().to_ascii_lowercase().as_str() {
            "" => PqFloor::None,
            name => PqFloor::from_name(name).ok_or(Error::Setup {
                what: "pq_floor",
                rule: "must be none or pq1",
            })?,
        };
        let relay_weights_pq_key = match relay_weights_pubkey_pq.trim() {
            "" => None,
            key => match PqWeightsKey::parse(key) {
                Ok(key) => Some(key),
                Err(rule) => {
                    tracing::warn!(
                        field = "relay_weights_pubkey_pq",
                        reason = %rule,
                        "OHTTP relay weights version 2 off"
                    );
                    None
                }
            },
        };
        if !keys.is_empty() {
            // The pairs are checked here, so that a malformed key is refused before anything is
            // installed, and the generation floor against them.
            let parsed = keys_of(&keys)?;
            let highest = parsed.generations().into_iter().max().unwrap_or(0);
            if min_signing_generation > highest {
                return Err(Error::Setup {
                    what: "min_signing_generation",
                    rule: "must not be above the highest configured signing generation",
                });
            }
        } else if min_signing_generation > 0 {
            return Err(Error::Setup {
                what: "min_signing_generation",
                rule: "needs the version 2 key pair (signing_pubkey_v2_ed25519, signing_pubkey_pq)",
            });
        }
        Ok(Self {
            keys,
            min_signing_generation,
            pq_floor,
            relay_weights_pq_key,
        })
    }
}

/// Each network's post-quantum floor from the app configuration (`pq_floor`).
static FLOORS: RwLock<[PqFloor; 2]> = RwLock::new([PqFloor::None, PqFloor::None]);

/// `network`'s post-quantum floor from the app configuration: every key document is held to it
/// (with `pq1`, a document without a hybrid configuration is a failed source, never classic).
pub(crate) fn pq_floor(network: Network) -> PqFloor {
    FLOORS.read().unwrap_or_else(PoisonError::into_inner)[slot(network)]
}

/// A network that requires the version 2 envelope: its settings and its verifier.
struct EnvelopeV2Slot {
    dir: PathBuf,
    values: EnvelopeV2Values,
    verifier: Arc<EnvelopeV2Verifier>,
    state_failure: Arc<StateFailure>,
    /// How far these settings got towards the engine.
    stage: SlotStage,
}

/// How far a network's version 2 settings got towards the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotStage {
    /// Installed in this library; the app's whole configuration is not accepted yet, so the
    /// engine may not get the verifier (the settings may still be taken back).
    Pending,
    /// The app's whole configuration was accepted ([`HandOff::Commit`]); the engine does not have
    /// the verifier yet.
    Accepted,
    /// The engine has the verifier.
    Handed,
}

/// What a [`hand_off_to_engine`] may hand over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HandOff {
    /// The app's whole configuration was accepted (`zcashlc_ohttp_envelope_v2_hand_off`): the
    /// settings in force become accepted, then the engine gets every verifier it lacks.
    Commit,
    /// Before an engine use (a sync start, the anchor lookup, a voting session): only settings
    /// accepted earlier, so that settings the app is still configuring never reach the engine.
    AcceptedOnly,
}

/// The networks that require the version 2 envelope.
static ENVELOPE_V2: RwLock<[Option<EnvelopeV2Slot>; 2]> = RwLock::new([None, None]);

/// The file of `network`'s anti-rollback state in `dir`.
pub(crate) fn rollback_state_path(dir: &Path, network: Network) -> PathBuf {
    dir.join(format!("ohttp-anti-rollback-{}.bin", network.as_str()))
}

/// The version 2 envelope keys of `keys` (one pair or two: current first).
fn keys_of(keys: &[String]) -> Result<EnvelopeV2Keys, Error> {
    match keys {
        [ed, slh] => EnvelopeV2Keys::new(&[(ed.as_str(), slh.as_str())]),
        [ed, slh, next_ed, next_slh] => EnvelopeV2Keys::new(&[
            (ed.as_str(), slh.as_str()),
            (next_ed.as_str(), next_slh.as_str()),
        ]),
        _ => Err(Error::Setup {
            what: "version 2 envelope keys",
            rule: "must be one key pair or two (ed25519, slh-dsa-sha2-256s; current first)",
        }),
    }
}

fn verifier_of(
    network: Network,
    dir: &Path,
    values: &EnvelopeV2Values,
) -> Result<EnvelopeV2Verifier, Error> {
    let keys = keys_of(&values.keys)?;
    let storage = FileRollbackStorage::new(rollback_state_path(dir, network));
    let rollback = AntiRollback::new(
        network,
        CompiledFloors::new(values.pq_floor, values.min_signing_generation),
        Box::new(storage),
    );
    EnvelopeV2Verifier::new(network, keys, Arc::new(rollback))
}

/// Installs the networks' post-quantum settings (`None`: the defaults, version 1 and no floor).
/// A network whose settings carry version 2 keys requires the version 2 envelope, its
/// anti-rollback state in `state_dir` (an absolute path, created if missing; app-private, kept
/// across restarts and updates). Version 2 keys without `state_dir`, a non-absolute `state_dir`
/// and `pq1` without the version 2 envelope are refused. Replaces the settings in force; a network
/// whose version 2 setting changes forgets its key and its prepared contexts, so that its next
/// request fetches the key afresh, and one whose settings are the same keeps its verifier (and
/// its verification budget). Nothing changes on an error. A network with the version 2 envelope
/// on and a `relay_weights_pubkey_pq` reads version 2 relay weights (`ohttp_weights_v2`), its
/// state in the same directory.
/// The state directory is made through `files` and the relay weights state opened through it,
/// never here.
///
/// The Slipstream engine gets each new verifier as it is once the app's whole configuration is
/// accepted ([`hand_off_to_engine`]): one
/// verifier, one verification budget and one anti-rollback state per network for both layers.
/// Once the engine has a network's verifier, any other post-quantum settings for that network
/// (other keys, floors or state directory, or none) are refused (`signing_pubkey_v2_ed25519`)
/// until the app restarts; a planned rotation uses the successor pair (`*_next`).
pub(crate) fn configure_envelope_v2(
    files: &dyn crate::ohttp_state_files::StateFiles,
    state_dir: Option<&Path>,
    mainnet: Option<&EnvelopeV2Values>,
    testnet: Option<&EnvelopeV2Values>,
) -> Result<(), Error> {
    if let Some(dir) = state_dir
        && (dir.as_os_str().is_empty() || !dir.is_absolute())
    {
        return Err(Error::Setup {
            what: "envelope_v2_state_directory",
            rule: "must be an absolute path",
        });
    }
    for values in [mainnet, testnet].into_iter().flatten() {
        if !values.keys.is_empty() && state_dir.is_none() {
            return Err(Error::Setup {
                what: "signing_pubkey_v2_ed25519",
                rule: "needs the state directory of the version 2 envelope",
            });
        }
        if values.pq_floor > PqFloor::None && (state_dir.is_none() || values.keys.is_empty()) {
            return Err(Error::Setup {
                what: "pq_floor",
                rule: "may be pq1 only on a network with the version 2 envelope on (its key pair \
                       and the state directory)",
            });
        }
    }
    let weights = |network: Network, values: Option<&EnvelopeV2Values>| {
        let values = values?;
        let key = values.relay_weights_pq_key.clone()?;
        let Some(dir) = state_dir.filter(|_| !values.keys.is_empty()) else {
            tracing::warn!(
                network = network.as_str(),
                field = "relay_weights_pubkey_pq",
                reason = "the version 2 envelope is off",
                "OHTTP relay weights version 2 off"
            );
            return None;
        };
        Some(WeightsV2Setting {
            key,
            dir: dir.to_path_buf(),
        })
    };
    let weights = (
        weights(Network::Mainnet, mainnet),
        weights(Network::Testnet, testnet),
    );
    let mut current = ENVELOPE_V2.write().unwrap_or_else(PoisonError::into_inner);
    let mut next: [Option<EnvelopeV2Slot>; 2] = [None, None];
    if let Some(dir) = state_dir {
        for (network, values) in [(Network::Mainnet, mainnet), (Network::Testnet, testnet)] {
            let Some(values) = values.filter(|v| !v.keys.is_empty()) else {
                continue;
            };
            // The verifier is built from the keys, the floors and the directory: a change of the
            // relay weights key alone keeps it (that key reaches the configuration through
            // `ohttp_weights_v2::set_settings`).
            let same = current[slot(network)].as_ref().filter(|s| {
                s.dir == dir
                    && s.values.keys == values.keys
                    && s.values.min_signing_generation == values.min_signing_generation
                    && s.values.pq_floor == values.pq_floor
            });
            next[slot(network)] = Some(match same {
                Some(s) => EnvelopeV2Slot {
                    dir: s.dir.clone(),
                    values: values.clone(),
                    verifier: Arc::clone(&s.verifier),
                    state_failure: Arc::clone(&s.state_failure),
                    stage: s.stage,
                },
                None => {
                    files.prepare_directory(dir).map_err(|_| Error::Setup {
                        what: "anti-rollback state directory",
                        rule: "must be a directory the app can create and write",
                    })?;
                    EnvelopeV2Slot {
                        dir: dir.to_path_buf(),
                        values: values.clone(),
                        verifier: Arc::new(verifier_of(network, dir, values)?),
                        state_failure: Arc::default(),
                        stage: SlotStage::Pending,
                    }
                }
            });
        }
    }
    // The engine reads the same verifiers (`ohttp_engine`), handed to it by
    // [`hand_off_to_engine`] once the app's whole configuration is accepted (never before). Each
    // new one is checked here as the engine checks it, so that the hand-off cannot be refused
    // later. Once the engine has a network's verifier, the network's post-quantum settings are
    // fixed for the process (the engine has no way back, nor a way to swap the verifier of the
    // clients it built).
    let engine = crate::ohttp_engine::engine();
    for network in [Network::Mainnet, Network::Testnet] {
        let unchanged = match (&current[slot(network)], &next[slot(network)]) {
            (Some(was), Some(is)) => Arc::ptr_eq(&was.verifier, &is.verifier),
            _ => false,
        };
        if engine.is_installed(network) && !unchanged {
            // The engine keeps the verifier it was handed for the process, and engine clients
            // already built keep theirs: any other settings for the network (other keys, floors,
            // state directory, or none) would split the layers. A planned key rotation uses the
            // successor pair (`*_next`), which the settings in force already carry.
            return Err(Error::Setup {
                what: "version 2 settings (signing_pubkey_v2_ed25519, signing_pubkey_pq, their \
                       successors, min_signing_generation, pq_floor, state directory)",
                rule: "of a network the sync engine reads the version 2 envelope of may not change \
                       until the app restarts",
            });
        }
        match &next[slot(network)] {
            None => {}
            Some(is) => crate::ohttp_engine::check_hand_off(
                network,
                &is.verifier,
                CompiledFloors::new(is.values.pq_floor, is.values.min_signing_generation),
            )
            .map_err(|e| Error::Setup {
                what: "version 2 envelope verifier",
                rule: match e {
                    crate::ohttp_engine::HandOffError::OtherNetwork => {
                        "must be of the network it is installed for"
                    }
                    crate::ohttp_engine::HandOffError::OtherFloors => {
                        "must be built with the floors of its settings"
                    }
                    crate::ohttp_engine::HandOffError::Refused(_) => {
                        "was refused by the sync engine"
                    }
                },
            })?,
        }
    }
    // Committed from here on: a key verified under the settings before is not registered.
    bump_config_epoch();
    for network in [Network::Mainnet, Network::Testnet] {
        let (was, is) = (&current[slot(network)], &next[slot(network)]);
        let unchanged = match (was, is) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(&a.verifier, &b.verifier),
            _ => false,
        };
        if !unchanged {
            forget_key(network);
        }
    }
    *current = next;
    *FLOORS.write().unwrap_or_else(PoisonError::into_inner) = [
        mainnet.map_or(PqFloor::None, |v| v.pq_floor),
        testnet.map_or(PqFloor::None, |v| v.pq_floor),
    ];
    drop(current);
    crate::ohttp_weights_v2::set_settings(weights.0, weights.1);
    crate::ohttp_config::reapply(files);
    Ok(())
}

/// Hands the verifier of each network with the version 2 envelope on that the engine does not
/// have yet to `engine` (`envelope_v2::install_verifier`: the same verifier, its floors), for
/// the settings the app's accepted configuration carries only ([`HandOff`]). Under the settings'
/// write lock,
/// as `configure_envelope_v2` and [`reset_envelope_v2_state`] are. Engine clients created
/// afterwards read the version 2 envelope; a sync session already running keeps what it started
/// with.
pub(crate) fn hand_off_to_engine(
    engine: &dyn crate::ohttp_engine::EngineEnvelopeV2,
    what: HandOff,
) -> Result<(), crate::ohttp_engine::HandOffError> {
    let mut current = ENVELOPE_V2.write().unwrap_or_else(PoisonError::into_inner);
    for network in [Network::Mainnet, Network::Testnet] {
        let Some(slot) = current[slot(network)]
            .as_mut()
            .filter(|s| s.stage != SlotStage::Handed)
        else {
            continue;
        };
        if what == HandOff::Commit {
            slot.stage = SlotStage::Accepted;
        }
        if slot.stage == SlotStage::Pending {
            // Settings the app is still configuring: they reach the engine with the app's commit. An
            // engine client created meanwhile is held to the network's floor (`ohttp_weights_v2`).
            tracing::warn!(
                network = network.as_str(),
                "OHTTP version 2 settings not handed to the sync engine yet: the configuration is \
                 being changed"
            );
            continue;
        }
        let floors = CompiledFloors::new(slot.values.pq_floor, slot.values.min_signing_generation);
        engine
            .install(network, Arc::clone(&slot.verifier), floors)
            .inspect_err(|e| {
                tracing::error!(network = network.as_str(), error = %e, "OHTTP version 2 hand-off");
            })?;
        slot.stage = SlotStage::Handed;
        if crate::ohttp_engine::session_started() {
            tracing::warn!(
                network = network.as_str(),
                "OHTTP version 2 settings handed to the sync engine after a sync session started: \
                 a running session keeps its setup until it restarts"
            );
        }
    }
    Ok(())
}

/// Raises the signed floor of `verifier`'s network to `floor`, only while `verifier` is still
/// that network's. Checked and raised under the settings' lock (then the floors', the order
/// `configure_envelope_v2` takes them in), so that no replacement lands between the two.
fn raise_signed_floor_under(verifier: &EnvelopeV2Verifier, floor: PqFloor) {
    let network = verifier.network();
    let current = ENVELOPE_V2.read().unwrap_or_else(PoisonError::into_inner);
    // `slot` is 0 or 1 (one per network), the length of the array.
    if current[slot(network)]
        .as_ref()
        .is_some_and(|s| std::ptr::eq(Arc::as_ptr(&s.verifier), verifier))
    {
        raise_signed_floor(network, floor);
    }
}

/// `network`'s verifier with the record of its state's last failure, when the network requires
/// the version 2 envelope.
pub(crate) fn envelope_v2_with_state(
    network: Network,
) -> Option<(Arc<EnvelopeV2Verifier>, Arc<StateFailure>)> {
    // `slot` is 0 or 1 (one per network), the length of the array.
    ENVELOPE_V2.read().unwrap_or_else(PoisonError::into_inner)[slot(network)]
        .as_ref()
        .map(|s| (Arc::clone(&s.verifier), Arc::clone(&s.state_failure)))
}

/// `network`'s verifier when it requires the version 2 envelope.
pub(crate) fn envelope_v2(network: Network) -> Option<Arc<EnvelopeV2Verifier>> {
    ENVELOPE_V2.read().unwrap_or_else(PoisonError::into_inner)[slot(network)]
        .as_ref()
        .map(|s| Arc::clone(&s.verifier))
}

/// The code of [`StateStatus::Off`] (`zcashlc_ohttp_envelope_v2_state_status`).
pub(crate) const ENVELOPE_V2_STATE_OFF: i32 = 0;
/// The code of [`StateStatus::Readable`].
pub(crate) const ENVELOPE_V2_STATE_READABLE: i32 = 1;
/// The code of [`StateStatus::Unreadable`].
pub(crate) const ENVELOPE_V2_STATE_UNREADABLE: i32 = 2;
/// The code of [`StateStatus::OtherNetwork`].
pub(crate) const ENVELOPE_V2_STATE_OTHER_NETWORK: i32 = 3;
/// The code of [`StateStatus::StorageFailing`].
pub(crate) const ENVELOPE_V2_STATE_STORAGE_FAILING: i32 = 4;
/// The code of `zcashlc_ohttp_envelope_v2_state_status` when the check itself failed.
pub(crate) const ENVELOPE_V2_STATE_INTERNAL_FAILURE: i32 = -1;

/// What a check of a network's anti-rollback state finds ([`envelope_v2_state_status`]). The
/// state is shared by this library and the engine (one verifier per network), so the check
/// answers for both, whichever of them met the failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StateStatus {
    /// The network does not read the version 2 envelope.
    Off,
    /// The state reads (or nothing is stored yet: the release's floors apply alone).
    Readable,
    /// The stored state is no state this release can read (damaged, truncated, an unknown
    /// format). Repaired by [`reset_envelope_v2_state`].
    Unreadable,
    /// The file holds the state of the other network (a misplaced file). Not reset: the app has to
    /// find out how it got there.
    OtherNetwork,
    /// The storage fails (the file cannot be opened or read). Not repaired by removing the file:
    /// the storage has to work again (protected data before the first unlock, a full disk).
    StorageFailing,
}

impl StateStatus {
    /// The status code of the FFI (`zcashlc_ohttp_envelope_v2_state_status`).
    pub(crate) fn code(self) -> i32 {
        match self {
            Self::Off => ENVELOPE_V2_STATE_OFF,
            Self::Readable => ENVELOPE_V2_STATE_READABLE,
            Self::Unreadable => ENVELOPE_V2_STATE_UNREADABLE,
            Self::OtherNetwork => ENVELOPE_V2_STATE_OTHER_NETWORK,
            Self::StorageFailing => ENVELOPE_V2_STATE_STORAGE_FAILING,
        }
    }

    fn of(verifier: &EnvelopeV2Verifier) -> Self {
        match verifier.rollback().state() {
            Ok(_) => Self::Readable,
            Err(RollbackError::UnreadableState) => Self::Unreadable,
            Err(RollbackError::OtherNetwork) => Self::OtherNetwork,
            Err(_) => Self::StorageFailing,
        }
    }
}

/// Reads `network`'s anti-rollback state and tells whether it can be used now (the file is shared
/// with the engine; an unreadable state shows whichever layer met it). A state that reads
/// but whose last write by this library failed (a full disk, a read-only file system) within the
/// verification window, with no envelope accepted since, is [`StateStatus::StorageFailing`]. A write failure only the engine
/// met is not seen here (the engine keeps its own record). Reads the state file; never on the
/// main thread.
pub(crate) fn envelope_v2_state_status(network: Network, now: u64) -> StateStatus {
    let Some((verifier, failure)) = envelope_v2_with_state(network) else {
        return StateStatus::Off;
    };
    match StateStatus::of(&verifier) {
        StateStatus::Readable
            if failure
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_some_and(|(error, at)| {
                    matches!(error, RollbackError::Storage(_) | RollbackError::Contended)
                        && now.saturating_sub(*at) < ENVELOPE_V2_VERIFICATION_WINDOW.as_secs()
                }) =>
        {
            StateStatus::StorageFailing
        }
        status => status,
    }
}

/// Repairs `network`'s anti-rollback state when it cannot be read ([`StateStatus::Unreadable`];
/// a file holding the other network's state is not touched: that is a misplaced file, not a
/// damaged one): removes the network's state file, under the lock its writers
/// take and only if it is still unreadable then. Until the next envelope is accepted the
/// release's compiled floors apply alone (the protection the removed state gave against an older
/// envelope is gone; the floors, the signing keys and the minimum signing generation still
/// hold). Then the network forgets its key and its prepared contexts, the record of the failure
/// is dropped, and the engine gets the verifier again, so that both layers fetch the envelope
/// afresh at their next request. Refused, with nothing changed, for a network without the
/// version 2 envelope, a state that reads and a storage that fails. Once the file is removed the
/// reset completes: a failure to make the removal durable is logged (the state that may come back
/// after a crash is the stricter one).
pub(crate) fn reset_envelope_v2_state(
    files: &dyn crate::ohttp_state_files::StateFiles,
    engine: &dyn crate::ohttp_engine::EngineEnvelopeV2,
    network: Network,
) -> Result<(), Error> {
    // The whole reset runs under the settings' write lock, as `configure_envelope_v2` does: no
    // other settings can be committed, or handed to the engine, between the check of the verifier
    // and the engine's installation of it. The lock order is the same as there (the settings,
    // then the state file's lock, then the keys); the state's failure record is taken once the
    // file's lock is released, as an acceptance takes them in the other order without the
    // settings' lock.
    let current = ENVELOPE_V2.write().unwrap_or_else(PoisonError::into_inner);
    let slot = current[slot(network)].as_ref().ok_or(Error::Setup {
        what: "anti-rollback state",
        rule: "exists only for a network with the version 2 envelope on",
    })?;
    // Settings the app is still configuring (and may take back) are not the ones to repair.
    if slot.stage == SlotStage::Pending {
        return Err(Error::Setup {
            what: "anti-rollback state",
            rule: "is reset only under accepted settings: the configuration is being changed",
        });
    }
    let unreadable = || StateStatus::of(&slot.verifier) == StateStatus::Unreadable;
    let outcome = files
        .reset_rollback_state(&rollback_state_path(&slot.dir, network), &unreadable)
        .map_err(|_| Error::Setup {
            what: "anti-rollback state",
            rule: "could not be removed: the storage fails",
        })?;
    if outcome == crate::ohttp_state_files::ResetOutcome::Kept {
        return Err(Error::Setup {
            what: "anti-rollback state",
            rule: "is reset only when it cannot be read: it reads, holds the other network's state, \
                   or its storage fails",
        });
    }
    tracing::warn!(
        network = network.as_str(),
        "OHTTP version 2 anti-rollback state removed by the app; the release's floors apply \
         alone until the next envelope is accepted"
    );
    // From here on the state is gone: everything that follows runs whatever happens.
    *slot
        .state_failure
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = None;
    bump_config_epoch();
    forget_key(network);
    // The engine gets the verifier again (a new installation: its caches and its record of the
    // failure go). One it does not have yet gets it at the next hand-off.
    if slot.stage == SlotStage::Handed {
        let floors = CompiledFloors::new(slot.values.pq_floor, slot.values.min_signing_generation);
        engine
            .install(network, Arc::clone(&slot.verifier), floors)
            .map_err(|e| {
                tracing::error!(
                    network = network.as_str(),
                    error = %e,
                    "OHTTP version 2 hand-off after the reset"
                );
                Error::Setup {
                    what: "version 2 envelope verifier",
                    rule: "was refused by the sync engine after the state was removed",
                }
            })?;
    }
    drop(current);
    Ok(())
}

fn envelope_v2_any() -> bool {
    ENVELOPE_V2
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .any(Option::is_some)
}

/// A key out of a version 2 envelope.
pub(crate) struct EnvelopeV2Key {
    pub(crate) config: SuiteKeyConfig,
    pub(crate) floor: PqFloor,
    pub(crate) not_after: u64,
    /// Whether this envelope gave a version 2 relay weights object that was taken (or is the one
    /// held).
    pub(crate) weights_supplied: WeightsObject,
}

/// The last failure of a network's anti-rollback state and when it happened (Unix seconds),
/// until an envelope is accepted again. Kept with the network's verifier: the verifications
/// such failures use up are not given back, so the refusals that follow for the verification
/// budget, within the budget's window, are the state's failure too. The lock is held across an
/// acceptance, so that what is kept is the outcome of the latest one.
#[derive(Debug, Default)]
pub(crate) struct StateFailure(Mutex<Option<(RollbackError, u64)>>);

/// Why a version 2 envelope gave no key.
#[derive(Debug)]
#[non_exhaustive]
pub(crate) enum AcceptError {
    /// The anti-rollback state failed (it cannot be read, belongs to another network, or its
    /// storage fails or stays contended). This says nothing about the envelope, and no other
    /// source can do better: only the app can repair the state. Its text names the failure,
    /// never a value.
    State(RollbackError),
    /// The envelope, or what it offers, was refused.
    Refused(Error),
}

impl std::fmt::Display for AcceptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::State(error) => write!(f, "{ENVELOPE_STATE_PREFIX}: {error}"),
            Self::Refused(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for AcceptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::State(error) => Some(error),
            Self::Refused(error) => Some(error),
        }
    }
}

impl From<Error> for AcceptError {
    fn from(error: Error) -> Self {
        Self::Refused(error)
    }
}

/// How the text of [`AcceptError::State`] begins.
pub(crate) const ENVELOPE_STATE_PREFIX: &str = "version 2 envelope state";

/// Whether `error` of an acceptance is the anti-rollback state's own failure, not a verdict on
/// the envelope.
fn is_state_failure(error: &RollbackError) -> bool {
    matches!(
        error,
        RollbackError::UnreadableState
            | RollbackError::OtherNetwork
            | RollbackError::Storage(_)
            | RollbackError::Contended
    )
}

/// Whether `error` is the verifier's refusal for having no verification left in its window: a
/// refusal that says nothing about the envelope.
fn is_budget_refusal(error: &Error) -> bool {
    matches!(error, Error::KeyConfig(detail) if detail.contains("verification budget"))
}

/// Accepts the version 2 envelope `body` at `now` (Unix seconds) with `verifier` (its state
/// persisted first; a failure of that state is [`AcceptError::State`], kept in `state`) and selects its key under the effective floor (the higher of the configured and the signed
/// one; `none` allows a classic key). With
/// `config`, the network's installed configuration, the version 2 relay weights object the
/// envelope carries is taken when the network reads them (`ohttp_weights_v2::take`); the key
/// stands whatever becomes of the object.
pub(crate) fn accept_envelope_v2(
    verifier: &EnvelopeV2Verifier,
    state: &StateFailure,
    body: &[u8],
    now: u64,
    selection: &KeySelection,
    config: Option<&OhttpConfig>,
) -> Result<EnvelopeV2Key, AcceptError> {
    let accepted = {
        let mut failure = state.0.lock().unwrap_or_else(PoisonError::into_inner);
        match verifier.accept(body, now) {
            Ok(accepted) => {
                *failure = None;
                accepted
            }
            Err(Error::Rollback(e)) if is_state_failure(&e) => {
                *failure = Some((e.clone(), now));
                return Err(AcceptError::State(e));
            }
            // The failed writes used the verifier's budget up: still the state's failure, while
            // the verifications of that failure are in the budget's window.
            Err(e) if is_budget_refusal(&e) => {
                return Err(match failure.as_ref() {
                    Some((error, at))
                        if now.saturating_sub(*at) < ENVELOPE_V2_VERIFICATION_WINDOW.as_secs() =>
                    {
                        AcceptError::State(error.clone())
                    }
                    _ => AcceptError::Refused(e),
                });
            }
            Err(e) => return Err(AcceptError::Refused(e)),
        }
    };
    let floor = accepted.floor();
    // Known from here on (before the relay weights object is taken, which may wait on its
    // file), whether or not this envelope's key is the one used; only while `verifier` is still
    // the network's (its settings may have been replaced during the fetch, and the floor of the
    // earlier ones must not land on the new ones).
    raise_signed_floor_under(verifier, floor);
    // Whether this envelope gave a valid relay weights object goes back with its key: a key
    // fetch that got none looks for the object alone elsewhere while one is due
    // (`ohttp_relay_sources`).
    let supplied = crate::ohttp_weights_v2::take(config, verifier.network(), &accepted, now);
    let config = select_key(accepted.configs(), selection, floor)?;
    Ok(EnvelopeV2Key {
        config,
        floor,
        not_after: accepted.not_after(),
        weights_supplied: supplied,
    })
}

// --- The version 2 envelope in DNS --------------------------------------------------------------

/// The DoH query URL (JSON API) of the TXT record `name` at `resolver`, as the crate builds the
/// version 1 one (the resolver asked not to forward the client's subnet where it supports that).
fn doh_url_for_name(resolver: &str, name: &str) -> String {
    if resolver.contains("dns.google") {
        format!("{resolver}?name={name}&type=TXT&edns_client_subnet=0.0.0.0/0")
    } else {
        format!("{resolver}?name={name}&type=TXT")
    }
}

/// The DoH query URL of the version 2 manifest (`pq.<keys DNS name>`) at `resolver`.
pub(crate) fn dns_v2_manifest_url(keys_dns_name: &str, resolver: &str) -> String {
    doh_url_for_name(resolver, &envelope_v2_manifest_name(keys_dns_name))
}

/// The DoH query URLs at `resolver` of the parts the manifest in the DoH answer `manifest_body`
/// names, in index order.
pub(crate) fn dns_v2_part_urls(
    keys_dns_name: &str,
    resolver: &str,
    manifest_body: &[u8],
) -> Result<Vec<String>, Error> {
    let manifest = EnvelopeV2Manifest::from_doh_json(manifest_body, keys_dns_name)?;
    Ok(manifest
        .part_names()
        .iter()
        .map(|name| doh_url_for_name(resolver, name))
        .collect())
}

/// The version 2 envelope assembled from the DoH answers to the manifest and to its parts (in
/// index order): checked for integrity only; it is accepted through the network's verifier (the
/// same signatures, budget and anti-rollback state as one from the relay).
pub(crate) fn dns_v2_assemble(
    keys_dns_name: &str,
    manifest_body: &[u8],
    part_bodies: &[&[u8]],
) -> Result<Vec<u8>, Error> {
    EnvelopeV2Manifest::from_doh_json(manifest_body, keys_dns_name)?
        .assemble_from_doh_json(part_bodies)
}

// --- The sealing benchmark ---------------------------------------------------------------------

// Compiled only into benchmark builds (feature `device-benchmarks`) and the tests.

/// A hybrid public key (the known-answer vector `pkRm` of the suite), for the benchmark only.
#[cfg(any(test, feature = "device-benchmarks"))]
const BENCH_HYBRID_PUBLIC_KEY: &str = include_str!("fixtures/ohttp_pq_bench_hybrid_pk.hex");
/// A classic X25519 public key (RFC 9180 A.1 `pkRm`), for the benchmark only.
#[cfg(any(test, feature = "device-benchmarks"))]
const BENCH_CLASSIC_PUBLIC_KEY: &str =
    "3948cfe0ad1ddb695d780e59077195da6c56506b207329794b4f7bd5f4b7c35e";

/// The benchmark's keys: classic and hybrid.
#[cfg(any(test, feature = "device-benchmarks"))]
fn bench_keys() -> Result<(SuiteKeyConfig, SuiteKeyConfig), Error> {
    let bad = || Error::Setup {
        what: "benchmark key",
        rule: "must be a valid public key",
    };
    let mut classic = vec![1u8];
    classic.extend(hex::decode(BENCH_CLASSIC_PUBLIC_KEY.trim()).map_err(|_| bad())?);
    let mut hybrid = 0x0051u16.to_be_bytes().to_vec();
    hybrid.push(2);
    hybrid.extend(hex::decode(BENCH_HYBRID_PUBLIC_KEY.trim()).map_err(|_| bad())?);
    Ok((
        SuiteKeyConfig::from_bytes(&classic).ok_or_else(bad)?,
        SuiteKeyConfig::from_bytes(&hybrid).ok_or_else(bad)?,
    ))
}

/// The time to seal one request, in nanoseconds, median and 95th percentile of each:
/// `[classic inline p50, p95, hybrid inline p50, p95, hybrid pooled (the sealing of a prepared
/// context) p50, p95, hybrid preparation p50, p95]`, over `iterations` sealings of a 2 KiB
/// request (the smallest size class) each. Uses keys of its own and contexts of its own: the
/// pool and the network keys are not touched. For measurements on real devices (benchmark builds
/// and the tests).
#[cfg(any(test, feature = "device-benchmarks"))]
pub(crate) fn seal_benchmark(iterations: usize) -> Result<[u64; 8], Error> {
    let iterations = iterations.clamp(1, 10_000);
    let (classic, hybrid) = bench_keys()?;
    let request = vec![0x41u8; 2048];
    let time = |f: &mut dyn FnMut() -> Result<(), Error>| -> Result<Vec<u64>, Error> {
        let mut samples = Vec::with_capacity(iterations);
        for _ in 0..iterations {
            let start = Instant::now();
            f()?;
            samples.push(u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX));
        }
        Ok(samples)
    };
    let classic_inline = time(&mut || {
        encapsulate_chunked_request_checked(&classic, PqFloor::None, &mut SuitePin::new(), &request)
            .map(drop)
    })?;
    let hybrid_inline = time(&mut || {
        encapsulate_chunked_request_checked(&hybrid, PqFloor::Pq1, &mut SuitePin::new(), &request)
            .map(drop)
    })?;
    let mut prepared = Vec::with_capacity(iterations);
    let prepare = time(&mut || {
        prepared.push(prepare_chunked_request_for(&hybrid)?);
        Ok(())
    })?;
    let mut contexts = prepared.into_iter();
    let pooled = time(&mut || {
        let context = contexts
            .next()
            .ok_or(Error::Seal("no prepared context".into()))?;
        context
            .seal_for(&hybrid, PqFloor::Pq1, &mut SuitePin::new(), &request)
            .map(drop)
    })?;
    let (a, b) = percentiles(classic_inline);
    let (c, d) = percentiles(hybrid_inline);
    let (e, f) = percentiles(pooled);
    let (g, h) = percentiles(prepare);
    Ok([a, b, c, d, e, f, g, h])
}

/// Median and 95th percentile (nearest rank).
#[cfg(any(test, feature = "device-benchmarks"))]
fn percentiles(mut samples: Vec<u64>) -> (u64, u64) {
    samples.sort_unstable();
    let at = |p: usize| samples[((samples.len() * p).div_ceil(100)).saturating_sub(1)];
    (at(50), at(95))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use zodl_ohttp_client::{
        AntiRollback, CasOutcome, CompiledFloors, EnvelopeCandidate, Error, FileRollbackStorage,
        KeyConfig, KeySelection, Network, PqFloor, RollbackError, RollbackStorage, Suite,
        SuiteKeyConfig, SuitePin,
    };

    use super::*;

    const HYBRID: Suite = Suite::MlKem1024P384HkdfSha384Aes256Gcm;
    const CLASSIC: Suite = Suite::X25519HkdfSha256Aes128Gcm;

    /// One `application/ohttp-keys` entry.
    fn entry(key_id: u8, kem: u16, public_key: &[u8], kdf: u16, aead: u16) -> Vec<u8> {
        let mut config = vec![key_id];
        config.extend_from_slice(&kem.to_be_bytes());
        config.extend_from_slice(public_key);
        config.extend_from_slice(&4u16.to_be_bytes());
        config.extend_from_slice(&kdf.to_be_bytes());
        config.extend_from_slice(&aead.to_be_bytes());
        let mut out = (config.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(&config);
        out
    }

    fn classic_doc() -> Vec<u8> {
        entry(
            1,
            0x0020,
            &hex::decode(BENCH_CLASSIC_PUBLIC_KEY).unwrap(),
            1,
            1,
        )
    }

    /// The classic entry, then a hybrid one of key id `hybrid_id`.
    fn both_doc(hybrid_id: u8) -> Vec<u8> {
        let hybrid = hex::decode(BENCH_HYBRID_PUBLIC_KEY.trim()).unwrap();
        [classic_doc(), entry(hybrid_id, 0x0051, &hybrid, 2, 2)].concat()
    }

    fn hybrid_config(hybrid_id: u8) -> SuiteKeyConfig {
        select_key(&both_doc(hybrid_id), &KeySelection::LIBRARY, PqFloor::None).unwrap()
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ohttp-pq-{}-{name}-{}", std::process::id(), now()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_pin_crosses_the_boundary_as_a_kem_id() {
        assert_eq!(pin_from_code(SUITE_UNPINNED).unwrap().suite(), None);
        assert_eq!(pin_from_code(0x0020).unwrap().suite(), Some(CLASSIC));
        assert_eq!(pin_from_code(0x0051).unwrap().suite(), Some(HYBRID));
        assert_eq!(suite_code(HYBRID), 0x0051);
        assert!(matches!(pin_from_code(0x0010), Err(Error::Setup { .. })));
    }

    #[test]
    fn a_document_without_a_hybrid_key_is_read_as_before() {
        let doc = classic_doc();
        let config = select_key(&doc, &KeySelection::LIBRARY, PqFloor::None).unwrap();
        let before = KeyConfig::select_with(&doc, &KeySelection::LIBRARY).unwrap();
        assert_eq!(config.suite(), CLASSIC);
        assert_eq!(config.to_bytes(), before.to_bytes().to_vec());
        assert!(matches!(
            select_key(&doc, &KeySelection::LIBRARY, PqFloor::Pq1),
            Err(Error::KeyConfig(_))
        ));
    }

    #[test]
    fn a_document_with_a_hybrid_key_selects_it() {
        let config = hybrid_config(9);
        assert_eq!(config.suite(), HYBRID);
        assert_eq!(config.key_id(), 9);
        let bytes = config.to_bytes();
        assert_eq!(bytes.len(), zodl_ohttp_client::HYBRID_KEY_BYTES);
        assert_eq!(SuiteKeyConfig::from_bytes(&bytes), Some(config));
    }

    #[test]
    fn the_classic_path_keeps_the_floor_and_the_pin() {
        let mut pin = SuitePin::new();
        admit_classic(PqFloor::None, &mut pin).unwrap();
        assert_eq!(pin.suite(), Some(CLASSIC));
        assert!(admit_classic(PqFloor::Pq1, &mut SuitePin::new()).is_err());
        let mut hybrid_pinned = SuitePin::from_suite(Some(HYBRID));
        assert!(admit_classic(PqFloor::None, &mut hybrid_pinned).is_err());
    }

    #[test]
    fn a_filled_pool_hits_and_an_empty_one_misses() {
        let pool = SenderPool::new(&SystemPoolHost, 4, Duration::from_secs(60));
        let config = hybrid_config(3);
        assert!(pool.take(&config).is_none());
        assert_eq!(pool.stats().misses, 1);
        assert_eq!(pool.install(Network::Testnet, &config), PoolBucket::Hybrid);
        assert_eq!(pool.fill(), 4);
        assert_eq!(pool.fill(), 0);
        for _ in 0..4 {
            assert_eq!(pool.take(&config).expect("a hit").suite(), HYBRID);
        }
        assert!(pool.take(&config).is_none());
        let stats = pool.stats();
        assert_eq!(
            (stats.hits, stats.misses, stats.ready, stats.prepared),
            (4, 2, 0, 4)
        );
    }

    #[test]
    fn a_key_change_discards_the_contexts() {
        let pool = SenderPool::new(&SystemPoolHost, 3, Duration::from_secs(60));
        let (old, new) = (hybrid_config(4), hybrid_config(5));
        pool.install(Network::Mainnet, &old);
        pool.fill();
        assert_eq!(pool.install(Network::Mainnet, &new), PoolBucket::Hybrid);
        assert_eq!(pool.stats().discarded, 3);
        assert!(pool.take(&old).is_none());
        pool.fill();
        let prepared = pool.take(&new).unwrap();
        assert!(prepared.is_for(&new) && !prepared.is_for(&old));
        assert_eq!(pool.install(Network::Mainnet, &new), PoolBucket::Hybrid);
        assert_eq!(pool.stats().ready, 2);
        let classic = select_key(&classic_doc(), &KeySelection::LIBRARY, PqFloor::None).unwrap();
        assert_eq!(pool.install(Network::Mainnet, &classic), PoolBucket::None);
        assert_eq!(pool.stats().ready, 0);
        assert_eq!(pool.fill(), 0);
    }

    /// The system, with a wall clock that a test moves forward by whole seconds, as the clock of
    /// a device that was suspended.
    struct SuspendedHost(AtomicU64);

    impl PoolHost for SuspendedHost {
        fn now(&self) -> SystemTime {
            SystemTime::now() + Duration::from_secs(self.0.load(Ordering::SeqCst))
        }

        fn cores(&self) -> usize {
            SystemPoolHost.cores()
        }

        fn lower_priority(&self) {
            SystemPoolHost.lower_priority();
        }

        fn spawn(
            &self,
            name: &str,
            work: Box<dyn FnOnce() + Send + 'static>,
        ) -> std::io::Result<()> {
            SystemPoolHost.spawn(name, work)
        }

        fn spawn_scoped<'scope>(
            &self,
            scope: &'scope std::thread::Scope<'scope, '_>,
            work: Box<dyn FnOnce() + Send + 'scope>,
        ) -> std::io::Result<()> {
            SystemPoolHost.spawn_scoped(scope, work)
        }
    }

    /// A device that cannot start a thread.
    struct NoThreadsHost;

    impl PoolHost for NoThreadsHost {
        fn now(&self) -> SystemTime {
            SystemTime::now()
        }

        fn cores(&self) -> usize {
            4
        }

        fn lower_priority(&self) {}

        fn spawn(
            &self,
            _name: &str,
            _work: Box<dyn FnOnce() + Send + 'static>,
        ) -> std::io::Result<()> {
            Err(std::io::Error::other("no thread"))
        }

        fn spawn_scoped<'scope>(
            &self,
            _scope: &'scope std::thread::Scope<'scope, '_>,
            _work: Box<dyn FnOnce() + Send + 'scope>,
        ) -> std::io::Result<()> {
            Err(std::io::Error::other("no thread"))
        }
    }

    #[test]
    fn a_pool_that_cannot_start_a_thread_stays_usable() {
        static STARVED: SenderPool = SenderPool::new(&NoThreadsHost, 2, Duration::from_secs(60));
        let config = hybrid_config(16);
        STARVED.install(Network::Testnet, &config);
        // No fill thread starts: nothing is prepared, and each thread is counted.
        assert_eq!(STARVED.fill(), 0);
        assert_eq!(STARVED.stats().prepare_failures, 2);
        // No refill thread starts: the refill flag is given up, so that a later refill can run.
        STARVED.warm();
        assert!(!STARVED.refilling.load(Ordering::SeqCst));
        // A request is sealed inline all the same.
        seal_with(&STARVED, &config, PqFloor::Pq1, &mut SuitePin::new(), b"x").unwrap();
        assert_eq!(STARVED.stats().misses, 1);
        STARVED.clear();
    }

    #[test]
    fn a_miss_on_a_warm_pool_asks_for_a_refill() {
        static HOST: SuspendedHost = SuspendedHost(AtomicU64::new(0));
        static MISSED: SenderPool = SenderPool::new(&HOST, 2, Duration::from_secs(60));
        let config = hybrid_config(17);
        MISSED.install(Network::Testnet, &config);
        MISSED.warm();
        wait_ready(&MISSED, 2);
        // Every context expires (the device was suspended): the next request finds none, is
        // sealed inline and asks for a refill.
        HOST.0.store(120, Ordering::SeqCst);
        assert_eq!(MISSED.stats().ready, 0);
        let misses = MISSED.stats().misses;
        seal_with(&MISSED, &config, PqFloor::Pq1, &mut SuitePin::new(), b"x").unwrap();
        assert_eq!(MISSED.stats().misses, misses + 1);
        wait_ready(&MISSED, 2);
        MISSED.clear();
    }

    /// A state that is read but cannot be written, as on a full or read-only disk.
    struct WriteFails;

    impl RollbackStorage for WriteFails {
        fn load(&self) -> Result<Option<Vec<u8>>, zodl_ohttp_client::StorageError> {
            Ok(None)
        }

        fn compare_and_swap(
            &self,
            _: u64,
            _: &[u8],
        ) -> Result<zodl_ohttp_client::CasOutcome, zodl_ohttp_client::StorageError> {
            Err(zodl_ohttp_client::StorageError("read-only".into()))
        }

        fn confirm(
            &self,
            _: u64,
        ) -> Result<zodl_ohttp_client::CasOutcome, zodl_ohttp_client::StorageError> {
            Err(zodl_ohttp_client::StorageError("read-only".into()))
        }
    }

    #[test]
    fn the_refusals_for_the_budget_after_a_failed_write_are_the_states_failure() {
        use crate::ohttp_envelope_bench::{ED25519_KEY, ENVELOPE, NOW, SLH_DSA_KEY};
        let keys = EnvelopeV2Keys::new(&[(ED25519_KEY, SLH_DSA_KEY)]).unwrap();
        let rollback = AntiRollback::new(
            Network::Testnet,
            CompiledFloors::new(PqFloor::Pq1, 0),
            Box::new(WriteFails),
        );
        let verifier = EnvelopeV2Verifier::new(Network::Testnet, keys, Arc::new(rollback)).unwrap();
        let state = StateFailure::default();
        let accept = |at: u64| {
            accept_envelope_v2(
                &verifier,
                &state,
                ENVELOPE,
                at,
                &KeySelection::LIBRARY,
                None,
            )
        };
        // Each failed write is charged to the verifier's budget of a window; the attempts after
        // the budget is used up are refused for the budget, which is the state's failure still.
        for attempt in 0..zodl_ohttp_client::ENVELOPE_V2_VERIFICATIONS_PER_WINDOW + 2 {
            match accept(NOW) {
                Err(AcceptError::State(RollbackError::Storage(_))) => {}
                Err(other) => panic!("attempt {attempt}: not the state's failure: {other}"),
                Ok(_) => panic!("attempt {attempt}: a key without its state stored"),
            }
        }
        // Past the budget's window after the last failure of the state, a refusal is no longer
        // put down to it (the verifier's own window, on the monotonic clock, still runs).
        let later = NOW + ENVELOPE_V2_VERIFICATION_WINDOW.as_secs() + 1;
        assert!(matches!(accept(later), Err(AcceptError::Refused(_))));
    }

    #[test]
    fn a_failing_state_is_told_apart_from_a_refused_envelope() {
        use crate::ohttp_envelope_bench::{ED25519_KEY, ENVELOPE, NOW, SLH_DSA_KEY};
        let values = EnvelopeV2Values {
            keys: vec![ED25519_KEY.to_owned(), SLH_DSA_KEY.to_owned()],
            min_signing_generation: 1,
            pq_floor: PqFloor::Pq1,
            relay_weights_pq_key: None,
        };
        // The state file's place is taken by a directory: the state can be neither read nor
        // written.
        let dir = temp_dir("state-fails");
        std::fs::create_dir_all(rollback_state_path(&dir, Network::Testnet)).unwrap();
        let verifier = verifier_of(Network::Testnet, &dir, &values).unwrap();
        let state = StateFailure::default();
        // Each attempt fails where the state is read, before the verifier's budget is charged.
        for attempt in 0..8 {
            match accept_envelope_v2(
                &verifier,
                &state,
                ENVELOPE,
                NOW,
                &KeySelection::LIBRARY,
                None,
            ) {
                Err(AcceptError::State(_)) => {}
                Err(other) => panic!("attempt {attempt}: not the state's failure: {other}"),
                Ok(_) => panic!("attempt {attempt}: a key without its state stored"),
            }
        }
        assert!(
            AcceptError::State(RollbackError::UnreadableState)
                .to_string()
                .starts_with(ENVELOPE_STATE_PREFIX)
        );
        // An envelope that is refused for what it is stays a refusal.
        assert!(matches!(
            accept_envelope_v2(
                &verifier,
                &state,
                br#"{"v":1}"#,
                NOW,
                &KeySelection::LIBRARY,
                None
            ),
            Err(AcceptError::Refused(_))
        ));
    }

    #[test]
    fn a_context_past_the_wall_clock_limit_is_never_used() {
        static HOST: SuspendedHost = SuspendedHost(AtomicU64::new(0));
        let pool = SenderPool::new(&HOST, 2, Duration::from_secs(60));
        let config = hybrid_config(15);
        pool.install(Network::Testnet, &config);
        pool.fill();
        assert_eq!(pool.stats().ready, 2);
        // As after a suspend: the monotonic age is small, the wall-clock age is not.
        HOST.0.store(120, Ordering::SeqCst);
        assert_eq!(pool.stats().ready, 0);
        assert_eq!(pool.stats().expired, 2);
        assert!(pool.take(&config).is_none());
    }

    #[test]
    fn a_context_of_an_earlier_key_is_never_added() {
        let pool = SenderPool::new(&SystemPoolHost, 2, Duration::from_secs(60));
        let (old, new) = (hybrid_config(6), hybrid_config(7));
        pool.install(Network::Testnet, &old);
        let (index, epoch, _, _) = pool.wanted().remove(0);
        let stale = prepare_chunked_request_for(&old).unwrap();
        pool.install(Network::Testnet, &new);
        pool.put(index, epoch, 0, stale);
        assert_eq!(pool.stats().ready, 0);
        assert_eq!(pool.stats().discarded, 1);
    }

    #[test]
    fn contexts_expire() {
        let pool = SenderPool::new(&SystemPoolHost, 2, Duration::from_millis(20));
        let config = hybrid_config(8);
        pool.install(Network::Testnet, &config);
        pool.fill();
        std::thread::sleep(Duration::from_millis(60));
        assert!(pool.take(&config).is_none());
        let stats = pool.stats();
        assert_eq!((stats.expired, stats.hits, stats.misses), (2, 0, 1));
        assert_eq!(pool.fill(), 2);
    }

    #[test]
    fn clear_drops_every_context_and_keeps_the_key() {
        let pool = SenderPool::new(&SystemPoolHost, 2, Duration::from_secs(60));
        let config = hybrid_config(10);
        pool.install(Network::Testnet, &config);
        pool.fill();
        pool.clear();
        assert_eq!(pool.stats().ready, 0);
        assert_eq!(pool.fill(), 2);
    }

    #[test]
    fn pooled_and_inline_sealings_have_the_same_shape() {
        static LOCAL: SenderPool = SenderPool::new(&SystemPoolHost, 2, Duration::from_secs(60));
        let config = hybrid_config(11);
        let request = vec![0x41u8; 100];
        let mut pin = SuitePin::new();
        let (inline, _) = seal_with(&LOCAL, &config, PqFloor::Pq1, &mut pin, &request).unwrap();
        assert_eq!(pin.suite(), Some(HYBRID));
        LOCAL.install(Network::Testnet, &config);
        LOCAL.fill();
        let hits = LOCAL.stats().hits;
        let (pooled, _) = seal_with(
            &LOCAL,
            &config,
            PqFloor::Pq1,
            &mut SuitePin::new(),
            &request,
        )
        .unwrap();
        assert_eq!(LOCAL.stats().hits, hits + 1);
        // The same header (key id and suite) and length; another encapsulated key.
        assert_eq!(pooled.len(), inline.len());
        assert_eq!(pooled[..7], inline[..7]);
        assert_eq!(pooled[0], 11);
        assert_ne!(pooled, inline);
        let mut classic_pin = SuitePin::from_suite(Some(CLASSIC));
        assert!(seal_with(&LOCAL, &config, PqFloor::None, &mut classic_pin, &request).is_err());
    }

    fn rollback(path: &Path) -> AntiRollback {
        AntiRollback::new(
            Network::Testnet,
            CompiledFloors::new(PqFloor::Pq1, 0),
            Box::new(FileRollbackStorage::new(path)),
        )
    }

    #[test]
    fn the_state_survives_a_restart_and_refuses_a_rollback() {
        let path = rollback_state_path(&temp_dir("rollback"), Network::Testnet);
        let configs = both_doc(12);
        rollback(&path)
            .accept_envelope(&EnvelopeCandidate::new(1, 0, 2, 1, &configs))
            .unwrap();
        // A new process reads the state back from the file.
        let restarted = rollback(&path);
        assert_eq!(restarted.state().unwrap().position(), Some((1, 2)));
        assert!(matches!(
            restarted.accept_envelope(&EnvelopeCandidate::new(1, 0, 1, 1, &configs)),
            Err(RollbackError::Rollback)
        ));
        // A key set without a hybrid configuration is below the compiled floor.
        let classic = classic_doc();
        assert!(matches!(
            restarted.accept_envelope(&EnvelopeCandidate::new(1, 0, 3, 0, &classic)),
            Err(RollbackError::BelowFloor(_))
        ));
    }

    #[test]
    fn the_storage_is_a_compare_and_swap() {
        let path = rollback_state_path(&temp_dir("cas"), Network::Testnet);
        let configs = both_doc(13);
        rollback(&path)
            .accept_envelope(&EnvelopeCandidate::new(1, 0, 1, 1, &configs))
            .unwrap();
        let written = std::fs::read(&path).unwrap();
        let version = zodl_ohttp_client::rollback_blob_version(&written);
        assert_eq!(version, 1);
        let a = FileRollbackStorage::new(&path);
        let b = FileRollbackStorage::new(&path);
        assert_eq!(a.load().unwrap().as_deref(), Some(written.as_slice()));
        assert_eq!(b.compare_and_swap(0, b"x").unwrap(), CasOutcome::Conflict);
        assert_eq!(std::fs::read(&path).unwrap(), written);
        assert_eq!(a.confirm(version).unwrap(), CasOutcome::Written);
        assert_eq!(a.confirm(version + 1).unwrap(), CasOutcome::Conflict);
        assert_eq!(
            a.compare_and_swap(version, &written).unwrap(),
            CasOutcome::Written
        );
        std::fs::write(&path, b"damaged").unwrap();
        assert!(matches!(
            rollback(&path).state(),
            Err(RollbackError::UnreadableState)
        ));
    }

    #[test]
    fn the_envelope_settings_are_checked() {
        let _guard = crate::ohttp_config::lock_installed_networks();
        let dir = temp_dir("settings");
        let values = |keys: &[&str]| EnvelopeV2Values {
            keys: keys.iter().map(|k| k.to_string()).collect(),
            min_signing_generation: 0,
            pq_floor: PqFloor::Pq1,
            relay_weights_pq_key: None,
        };
        let ed = format!("ed25519:1:{}", "11".repeat(32));
        let slh = format!("slh-dsa-sha2-256s:1:{}", "22".repeat(64));
        assert!(verifier_of(Network::Testnet, &dir, &values(&[&ed])).is_err());
        assert!(verifier_of(Network::Testnet, &dir, &values(&[&slh, &ed])).is_err());
        // A version 1 envelope (JSON) is never accepted by a version 2 verifier.
        let synthetic = [
            crate::ohttp_envelope_bench::ED25519_KEY,
            crate::ohttp_envelope_bench::SLH_DSA_KEY,
        ];
        let verifier = verifier_of(Network::Testnet, &dir, &values(&synthetic))
            .expect("the synthetic key pair is valid");
        assert!(
            accept_envelope_v2(
                &verifier,
                &StateFailure::default(),
                br#"{"v":1}"#,
                now(),
                &KeySelection::LIBRARY,
                None
            )
            .is_err()
        );
        configure_envelope_v2(
            &crate::ohttp_state_files::SystemStateFiles,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(envelope_v2(Network::Mainnet).is_none());
        assert!(envelope_v2(Network::Testnet).is_none());
    }

    #[test]
    fn the_refill_threads_follow_the_cores() {
        for (cores, threads) in [
            (1, 1),
            (2, 1),
            (3, 2),
            (4, 2),
            (5, 4),
            (6, 4),
            (8, 4),
            (16, 4),
        ] {
            assert_eq!(refill_threads_for(cores), threads, "{cores} cores");
        }
    }

    /// Waits until `pool` holds `ready` contexts (the background refill), at most 30 s.
    fn wait_ready(pool: &SenderPool, ready: u64) {
        let start = std::time::Instant::now();
        while pool.stats().ready != ready {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "the pool never reached {ready}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn the_pool_fills_once_warm_and_refills_after_a_context_is_used() {
        static WARM: SenderPool = SenderPool::new(&SystemPoolHost, 3, Duration::from_secs(60));
        let config = hybrid_config_for_warm_test();
        WARM.install(Network::Testnet, &config);
        WARM.fill();
        // Not warm: a used context is not replaced.
        seal_with(&WARM, &config, PqFloor::Pq1, &mut SuitePin::new(), b"x").unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(WARM.stats().ready, 2);
        // Warm: filled to the target, and refilled after each use.
        WARM.warm();
        assert!(WARM.is_warm());
        wait_ready(&WARM, 3);
        seal_with(&WARM, &config, PqFloor::Pq1, &mut SuitePin::new(), b"x").unwrap();
        wait_ready(&WARM, 3);
        // An idle pool prepares nothing more: the count stays where it is.
        let prepared = WARM.stats().prepared;
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(WARM.stats().prepared, prepared);
        // Cleared (the app went to the background): empty and no longer warm.
        WARM.clear();
        assert!(!WARM.is_warm());
        assert_eq!(WARM.stats().ready, 0);
    }

    #[test]
    fn pq1_is_refused_without_the_version_2_envelope() {
        let _guard = crate::ohttp_config::lock_installed_networks();
        let floor_only = EnvelopeV2Values {
            pq_floor: PqFloor::Pq1,
            ..EnvelopeV2Values::default()
        };
        assert!(matches!(
            configure_envelope_v2(
                &crate::ohttp_state_files::SystemStateFiles,
                None,
                None,
                Some(&floor_only)
            ),
            Err(Error::Setup {
                what: "pq_floor",
                ..
            })
        ));
        assert!(matches!(
            configure_envelope_v2(
                &crate::ohttp_state_files::SystemStateFiles,
                Some(&temp_dir("floor")),
                Some(&floor_only),
                None
            ),
            Err(Error::Setup {
                what: "pq_floor",
                ..
            })
        ));
        // Nothing was installed.
        assert_eq!(pq_floor(Network::Mainnet), PqFloor::None);
        assert_eq!(pq_floor(Network::Testnet), PqFloor::None);
    }

    /// A DoH JSON answer carrying the TXT `value` for `record`.
    fn doh_answer(record: &str, value: &str) -> Vec<u8> {
        let data: Vec<String> = value
            .as_bytes()
            .chunks(255)
            .map(|c| format!("\"{}\"", std::str::from_utf8(c).unwrap()))
            .collect();
        format!(
            r#"{{"Status":0,"Answer":[{{"name":"{record}.","type":16,"data":"{}"}}]}}"#,
            data.join(" ").replace('"', "\\\"")
        )
        .into_bytes()
    }

    /// The DoH answers that publish `envelope` in DNS under `keys_name`: the manifest, then the
    /// parts, for the resolver `resolver`; and the part URLs the client asks for.
    fn dns_publication(
        envelope: &[u8],
        keys_name: &str,
        resolver: &str,
    ) -> (Vec<u8>, Vec<String>, Vec<Vec<u8>>) {
        use base64::Engine as _;
        use sha2::Digest as _;
        let text = base64::engine::general_purpose::STANDARD.encode(envelope);
        let chunks: Vec<&str> = text
            .as_bytes()
            .chunks(zodl_ohttp_client::ENVELOPE_V2_DNS_MAX_PART_CHARS)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let n = chunks.len();
        let g = hex::encode(sha2::Sha256::digest(text.as_bytes()));
        let manifest = doh_answer(
            &format!("pq.{keys_name}"),
            &format!("v=2;g={g};n={n};l={}", text.len()),
        );
        let urls = dns_v2_part_urls(keys_name, resolver, &manifest).unwrap();
        let parts = (0..n)
            .map(|i| {
                doh_answer(
                    &format!("p{i}.{}.{keys_name}", &g[..32]),
                    &format!("{i}/{n}:{}", chunks[i]),
                )
            })
            .collect();
        (manifest, urls, parts)
    }

    fn hybrid_config_for_warm_test() -> SuiteKeyConfig {
        hybrid_config(14)
    }

    #[test]
    fn the_version_2_envelope_is_assembled_from_its_dns_parts() {
        let envelope: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        let keys_name = "testnet.ohttp-keys.example";
        let resolver = "https://cloudflare-dns.com/dns-query";
        assert_eq!(
            dns_v2_manifest_url(keys_name, resolver),
            format!("{resolver}?name=pq.{keys_name}&type=TXT")
        );
        let (manifest, urls, parts) = dns_publication(&envelope, keys_name, resolver);
        assert!(parts.len() > 1);
        assert_eq!(urls.len(), parts.len());
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        assert_eq!(
            dns_v2_assemble(keys_name, &manifest, &refs).unwrap(),
            envelope
        );
        assert!(dns_v2_assemble(keys_name, &manifest, &refs[1..]).is_err());
        let mut swapped = refs.clone();
        swapped.swap(0, 1);
        assert!(dns_v2_assemble(keys_name, &manifest, &swapped).is_err());
        // The manifest of another keys name is refused.
        assert!(dns_v2_part_urls("mainnet.ohttp-keys.example", resolver, &manifest).is_err());
    }

    /// A valid key pair of signing generation `g`: the Ed25519 key of the seed `[seed; 32]` and
    /// a syntactically valid SLH-DSA key (any 64 bytes).
    fn pair(seed: u8, g: u64) -> (String, String) {
        let ed = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
        (
            format!("ed25519:{g}:{}", hex::encode(ed.to_bytes())),
            format!("slh-dsa-sha2-256s:{g}:{}", hex::encode([seed; 64])),
        )
    }

    #[test]
    fn the_app_configuration_names_are_read() {
        let (ed, pq) = pair(0x51, 1);
        let (ed2, pq2) = pair(0x52, 2);
        let relay = format!("ml-dsa-87:3:{}", "ef".repeat(2592));
        let v = EnvelopeV2Values::from_config(&ed, &pq, "", "", 1, "pq1", &relay).unwrap();
        assert_eq!(v.keys, vec![ed.clone(), pq.clone()]);
        assert_eq!((v.min_signing_generation, v.pq_floor), (1, PqFloor::Pq1));
        assert_eq!(
            v.relay_weights_pq_key.as_ref().map(|k| k.text()),
            Some(relay.clone())
        );
        let off = EnvelopeV2Values::from_config("", "", "", "", 0, "", "").unwrap();
        assert!(off.keys.is_empty() && off.pq_floor == PqFloor::None);
        // Trimmed and read in either case, the floor too.
        let upper = EnvelopeV2Values::from_config(
            &format!(
                " {} ",
                ed.to_ascii_uppercase().replace("ED25519", "ed25519")
            ),
            &format!("{pq}\n"),
            "",
            "",
            0,
            " PQ1 ",
            &format!(" {} ", relay.to_ascii_uppercase()),
        )
        .unwrap();
        assert_eq!(upper.keys, vec![ed.clone(), pq.clone()]);
        assert_eq!(upper.pq_floor, PqFloor::Pq1);
        assert_eq!(
            upper.relay_weights_pq_key.map(|k| k.text()),
            Some(relay.clone())
        );
        // A half pair, a successor without a current pair, another floor, a malformed key.
        assert!(EnvelopeV2Values::from_config(&ed, "", "", "", 0, "", "").is_err());
        assert!(EnvelopeV2Values::from_config("", "", &ed, &pq, 0, "", "").is_err());
        assert!(EnvelopeV2Values::from_config("", "", "", "", 0, "pq2", "").is_err());
        assert!(
            EnvelopeV2Values::from_config(
                &format!("ed25519:1:{}", "zz".repeat(32)),
                &pq,
                "",
                "",
                0,
                "",
                ""
            )
            .is_err()
        );
        // The generation floor: not above the configured generations, not without keys.
        assert!(matches!(
            EnvelopeV2Values::from_config(&ed, &pq, "", "", 2, "", ""),
            Err(Error::Setup {
                what: "min_signing_generation",
                ..
            })
        ));
        assert!(matches!(
            EnvelopeV2Values::from_config("", "", "", "", 1, "", ""),
            Err(Error::Setup {
                what: "min_signing_generation",
                ..
            })
        ));
        // A malformed relay weights key is no error: version 2 relay weights stay off.
        let malformed =
            EnvelopeV2Values::from_config("", "", "", "", 0, "", "ml-dsa-87:1:00").unwrap();
        assert!(malformed.relay_weights_pq_key.is_none());
        let both = EnvelopeV2Values::from_config(&ed, &pq, &ed2, &pq2, 2, "none", "").unwrap();
        assert_eq!(both.keys.len(), 4);
    }

    #[test]
    fn partial_version_2_settings_are_refused() {
        crate::ohttp_weights_v2::tests::isolated(
            "ohttp_pq::tests::partial_version_2_settings_are_refused",
            partial_version_2_settings_are_refused_in_isolation,
        );
    }

    fn partial_version_2_settings_are_refused_in_isolation() {
        let _guard = crate::ohttp_config::lock_installed_networks();
        let (ed, pq) = pair(0x53, 1);
        let keys = EnvelopeV2Values::from_config(&ed, &pq, "", "", 0, "", "").unwrap();
        // Keys without the state directory, a directory that is not absolute.
        assert!(matches!(
            configure_envelope_v2(
                &crate::ohttp_state_files::SystemStateFiles,
                None,
                None,
                Some(&keys)
            ),
            Err(Error::Setup {
                what: "signing_pubkey_v2_ed25519",
                ..
            })
        ));
        for dir in ["", "relative/dir"] {
            assert!(matches!(
                configure_envelope_v2(
                    &crate::ohttp_state_files::SystemStateFiles,
                    Some(Path::new(dir)),
                    None,
                    Some(&keys)
                ),
                Err(Error::Setup {
                    what: "envelope_v2_state_directory",
                    ..
                })
            ));
        }
        assert!(envelope_v2(Network::Testnet).is_none());
        // Accepted with an absolute directory; then back to the defaults.
        configure_envelope_v2(
            &crate::ohttp_state_files::SystemStateFiles,
            Some(&temp_dir("partial")),
            None,
            Some(&keys),
        )
        .unwrap();
        assert!(envelope_v2(Network::Testnet).is_some());
        configure_envelope_v2(
            &crate::ohttp_state_files::SystemStateFiles,
            None,
            None,
            None,
        )
        .unwrap();
        assert!(envelope_v2(Network::Testnet).is_none());
    }

    #[test]
    fn a_key_verified_under_an_earlier_configuration_is_not_registered() {
        crate::ohttp_weights_v2::tests::isolated(
            "ohttp_pq::tests::a_key_verified_under_an_earlier_configuration_is_not_registered",
            a_key_verified_under_an_earlier_configuration_is_not_registered_in_isolation,
        );
    }

    fn a_key_verified_under_an_earlier_configuration_is_not_registered_in_isolation() {
        let _guard = crate::ohttp_config::lock_installed_networks();
        let config = hybrid_config(12);
        let epoch = config_epoch();
        configure_envelope_v2(
            &crate::ohttp_state_files::SystemStateFiles,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            register_key_at(epoch, Network::Mainnet, &config, PqFloor::None),
            Registration::Superseded
        );
        // An unregistered key on a process without version 2 or a floor: none.
        assert_eq!(floor_for(&config, None), PqFloor::None);
        assert_eq!(
            register_key_at(config_epoch(), Network::Mainnet, &config, PqFloor::Pq1),
            Registration::Registered
        );
        assert_eq!(floor_for(&config, None), PqFloor::Pq1);
        // A key that is not the registered one, named for its network (no version 2 here): the
        // floor of that network's registered key, and none for the other network.
        let other = hybrid_config(19);
        assert_eq!(floor_for(&other, Some(Network::Mainnet)), PqFloor::Pq1);
        assert_eq!(floor_for(&other, Some(Network::Testnet)), PqFloor::None);
        forget_key(Network::Mainnet);
        assert_eq!(floor_for(&other, Some(Network::Mainnet)), PqFloor::None);
        // A floor that an envelope of the network signed since (accepted for another key, or
        // for its relay weights object alone) reaches the key in use, and is never lowered.
        assert_eq!(
            register_key_at(config_epoch(), Network::Mainnet, &other, PqFloor::None),
            Registration::Registered
        );
        assert_eq!(floor_for(&other, Some(Network::Mainnet)), PqFloor::None);
        raise_signed_floor(Network::Mainnet, PqFloor::Pq1);
        raise_signed_floor(Network::Mainnet, PqFloor::None);
        assert_eq!(floor_for(&other, Some(Network::Mainnet)), PqFloor::Pq1);
        // The same key registered for both networks: a sealing is held to the signed floor of
        // the network it names, and one that names none to the higher of the two.
        assert_eq!(
            register_key_at(config_epoch(), Network::Testnet, &other, PqFloor::None),
            Registration::Registered
        );
        assert_eq!(floor_for(&other, Some(Network::Testnet)), PqFloor::None);
        assert_eq!(floor_for(&other, Some(Network::Mainnet)), PqFloor::Pq1);
        assert_eq!(floor_for(&other, None), PqFloor::Pq1);
        forget_key(Network::Testnet);
        forget_key(Network::Mainnet);
        assert_eq!(floor_for(&other, Some(Network::Mainnet)), PqFloor::None);
    }

    #[test]
    fn clear_stops_a_running_refill() {
        static CLEARED: SenderPool = SenderPool::new(&SystemPoolHost, 16, Duration::from_secs(60));
        let config = hybrid_config(13);
        CLEARED.install(Network::Testnet, &config);
        CLEARED.warm();
        let start = std::time::Instant::now();
        while CLEARED.stats().prepared == 0 {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "the refill never started"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        CLEARED.clear();
        // Every thread of the refill stops at its next context: nothing is added after the clear.
        let start = std::time::Instant::now();
        while CLEARED.refilling.load(Ordering::Acquire) {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "the refill never stopped"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(CLEARED.stats().ready, 0);
        assert!(!CLEARED.is_warm());
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(CLEARED.stats().ready, 0);
    }

    #[test]
    fn a_pool_warmed_right_after_a_clear_fills_again() {
        static REWARMED: SenderPool = SenderPool::new(&SystemPoolHost, 16, Duration::from_secs(60));
        let config = hybrid_config(16);
        REWARMED.install(Network::Testnet, &config);
        REWARMED.warm();
        let start = std::time::Instant::now();
        while REWARMED.stats().prepared == 0 {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "the refill never started"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        // The refill may still run: the clear cuts it short, and the warm that follows finds it
        // running. The pool fills again all the same.
        REWARMED.clear();
        REWARMED.warm();
        let start = std::time::Instant::now();
        while REWARMED.stats().ready < 16 {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "the pool never filled again"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(REWARMED.is_warm());
    }

    #[test]
    fn a_key_change_during_a_refill_fills_the_new_key() {
        static ROTATED: SenderPool = SenderPool::new(&SystemPoolHost, 16, Duration::from_secs(60));
        let (old, new) = (hybrid_config(17), hybrid_config(18));
        ROTATED.install(Network::Testnet, &old);
        ROTATED.warm();
        let start = std::time::Instant::now();
        while ROTATED.stats().prepared == 0 {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "the refill never started"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        // As `register_key` for a new hybrid key: the refill may still run for the old one, so
        // the request finds it running. Its round is refused and the next one fills the new key.
        assert_eq!(ROTATED.install(Network::Testnet, &new), PoolBucket::Hybrid);
        ROTATED.request_refill();
        let start = std::time::Instant::now();
        while ROTATED.stats().ready < 16 {
            assert!(
                start.elapsed() < Duration::from_secs(30),
                "the new key's contexts were never prepared"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(ROTATED.take(&old).is_none());
        assert!(ROTATED.take(&new).is_some());
    }

    #[test]
    fn a_refill_requested_before_a_clear_adds_nothing_after_it() {
        let pool = SenderPool::new(&SystemPoolHost, 4, Duration::from_secs(60));
        let config = hybrid_config(15);
        pool.install(Network::Testnet, &config);
        // As a refill that was let through (the pool warm) and starts only after the clear: it
        // draws its jobs up from the cleared pool, with the buckets' new epochs.
        let noted = pool.clears.load(Ordering::Acquire);
        pool.clear();
        assert_eq!(pool.fill_since(noted), (0, true));
        assert_eq!(pool.stats().ready, 0);
        assert_eq!(pool.stats().prepared, 0);
        // A refill let through after the clear fills as before.
        assert_eq!(pool.fill(), 4);
        assert_eq!(pool.stats().ready, 4);
    }

    #[test]
    fn a_synthetic_version_2_envelope_gives_the_hybrid_key_under_pq1() {
        use crate::ohttp_envelope_bench::{ED25519_KEY, ENVELOPE, NOW, SLH_DSA_KEY};
        let values = EnvelopeV2Values {
            keys: vec![ED25519_KEY.to_owned(), SLH_DSA_KEY.to_owned()],
            min_signing_generation: 1,
            pq_floor: PqFloor::Pq1,
            relay_weights_pq_key: None,
        };
        let dir = temp_dir("synthetic");
        let verifier = verifier_of(Network::Testnet, &dir, &values).unwrap();
        let key = accept_envelope_v2(
            &verifier,
            &StateFailure::default(),
            ENVELOPE,
            NOW,
            &KeySelection::LIBRARY,
            None,
        )
        .unwrap();
        assert_eq!(key.config.suite(), HYBRID);
        assert_eq!(key.floor, PqFloor::Pq1);
        assert!(key.not_after > NOW);
        // Persisted before the key was handed out.
        assert!(rollback_state_path(&dir, Network::Testnet).exists());
        // Another network's verifier refuses it; so does a time outside its validity.
        let mainnet = verifier_of(Network::Mainnet, &temp_dir("synthetic-main"), &values).unwrap();
        assert!(
            accept_envelope_v2(
                &mainnet,
                &StateFailure::default(),
                ENVELOPE,
                NOW,
                &KeySelection::LIBRARY,
                None
            )
            .is_err()
        );
        let later = verifier_of(Network::Testnet, &temp_dir("synthetic-late"), &values).unwrap();
        assert!(
            accept_envelope_v2(
                &later,
                &StateFailure::default(),
                ENVELOPE,
                NOW + 86_400,
                &KeySelection::LIBRARY,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn the_benchmark_runs() {
        let result = seal_benchmark(3).unwrap();
        assert!(result.iter().all(|&ns| ns > 0));
        for pair in result.chunks(2) {
            assert!(pair[0] <= pair[1]);
        }
    }
}
