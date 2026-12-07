//! Version 2 relay weights (`zodl-ohttp-client`, feature `unstable-relay-weights-v2`): the
//! object a policy version 2 envelope carries, signed with Ed25519 and ML-DSA-87, which sets the
//! shares of a network's relays and may exclude some of them.
//!
//! - **On** for a network only with all of: the version 2 envelope on (its key pair and the state
//!   directory, [`crate::ohttp_pq::configure_envelope_v2`]), a well-formed
//!   `relay_weights_pubkey_pq` (`ml-dsa-87:<generation>:<5184 hex>`) and the network's Ed25519
//!   relay weights key (`relay_weights_pubkey`). Otherwise off, exactly the version 1 behaviour,
//!   with one log line naming the field and the reason (never a value). Nothing here is a
//!   configuration error and nothing fails a request.
//! - **One state per process.** The key goes onto the installed configuration
//!   ([`apply`], `ohttp_config`), so the transport's relay choice, the key fetch and the engine
//!   (which gets the same `OhttpNetworks`) read one relay weights state, the crate's.
//! - **Storage.** One file per network in the state directory,
//!   `ohttp-relay-weights-v2-<network>.bin` (`FileRelayWeightsStorage`: mode 0600, written to a
//!   temporary file and renamed, with an exclusive lock file for its lifetime), opened once per
//!   process and loaded before the first request. A file that cannot be opened or read is logged
//!   and left out: the crate then works from memory (the application's shares until an object is
//!   taken), never a lockout. The rollback floor it keeps refuses an older object across
//!   restarts.
//! - **Taken** from every accepted version 2 envelope ([`take`]); an object that is refused never
//!   refuses the envelope or its key.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, RwLock};

use zodl_ohttp_client::{
    AcceptedEnvelopeV2, FileRelayWeightsStorage, Network, OhttpConfig, OhttpNetworks,
    RelayWeightsStorage, RelayWeightsV2Event, RelayWeightsV2Refused,
};

/// The length of an ML-DSA-87 public key, in bytes.
const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2592;

/// A network's post-quantum relay weights key: its generation and the raw key in lower-case hex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PqWeightsKey {
    pub generation: u64,
    pub hex: String,
}

impl PqWeightsKey {
    /// `text` read as `ml-dsa-87:<decimal generation>:<hex of an ML-DSA-87 public key>` (trimmed,
    /// either case), or the rule it breaks (never the value).
    pub(crate) fn parse(text: &str) -> Result<Self, &'static str> {
        let text = text.trim();
        let mut parts = text.splitn(3, ':');
        let (Some(alg), Some(generation), Some(hex_key)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return Err("must be ml-dsa-87:<generation>:<hex>");
        };
        if !alg.eq_ignore_ascii_case("ml-dsa-87") {
            return Err("must name ml-dsa-87");
        }
        if generation.is_empty()
            || generation.len() > 20
            || !generation.bytes().all(|b| b.is_ascii_digit())
            || (generation.len() > 1 && generation.starts_with('0'))
        {
            return Err("must carry a decimal generation");
        }
        let generation = generation
            .parse::<u64>()
            .map_err(|_| "must carry a decimal generation")?;
        if generation == 0 {
            return Err("must carry a generation from 1");
        }
        if hex_key.len() != 2 * ML_DSA_87_PUBLIC_KEY_BYTES
            || !hex_key.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("must be the ML-DSA-87 public key in hex");
        }
        Ok(Self {
            generation,
            hex: hex_key.to_ascii_lowercase(),
        })
    }

    /// The key in its configured form, lower-case.
    pub(crate) fn text(&self) -> String {
        format!("ml-dsa-87:{}:{}", self.generation, self.hex)
    }
}

/// What turns version 2 relay weights on for a network: its key and the state directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WeightsV2Setting {
    pub key: PqWeightsKey,
    pub dir: PathBuf,
}

/// The settings of mainnet and testnet, from the post-quantum configuration.
static SETTINGS: RwLock<[Option<WeightsV2Setting>; 2]> = RwLock::new([None, None]);

fn slot(network: Network) -> usize {
    match network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
    }
}

/// Replaces the settings of both networks (`None`: off). The caller re-applies the installed
/// configuration afterwards (`ohttp_config::reapply`).
pub(crate) fn set_settings(mainnet: Option<WeightsV2Setting>, testnet: Option<WeightsV2Setting>) {
    *SETTINGS.write().unwrap_or_else(PoisonError::into_inner) = [mainnet, testnet];
}

/// The file of `network`'s relay weights state in `dir`.
pub(crate) fn storage_path(dir: &Path, network: Network) -> PathBuf {
    dir.join(format!("ohttp-relay-weights-v2-{}.bin", network.as_str()))
}

/// `base` with each network's post-quantum relay weights key where its setting turns it on, and
/// as it is elsewhere. A key the configuration cannot take (no Ed25519 relay weights key, a key
/// the crate refuses) is logged and left out.
pub(crate) fn apply(base: &OhttpNetworks) -> OhttpNetworks {
    let settings = SETTINGS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let config = |network: Network| -> Option<OhttpConfig> {
        let config = base.get(network)?.clone();
        let Some(setting) = &settings[slot(network)] else {
            return Some(config);
        };
        if config.relay_weights_key().is_none() {
            tracing::warn!(
                network = network.as_str(),
                field = "relay_weights_pubkey_pq",
                reason = "the network has no relay_weights_pubkey",
                "OHTTP relay weights version 2 off"
            );
            return Some(config);
        }
        match config
            .clone()
            .with_relay_weights_pq_key(setting.key.generation, &setting.key.hex)
        {
            Ok(with_key) => Some(with_key),
            Err(error) => {
                tracing::warn!(
                    network = network.as_str(),
                    field = "relay_weights_pubkey_pq",
                    reason = %error,
                    "OHTTP relay weights version 2 off"
                );
                Some(config)
            }
        }
    };
    OhttpNetworks::new(config(Network::Mainnet), config(Network::Testnet))
        .unwrap_or_else(|error| {
            // For one: both networks carry the same post-quantum relay weights key.
            tracing::warn!(
                field = "relay_weights_pubkey_pq",
                reason = %error,
                "OHTTP relay weights version 2 off for both networks"
            );
            base.clone()
        })
}

/// The storages opened in this process, by file: each is opened once (a second open of the
/// same file is refused while the first holds its lock).
static OPENED: LazyLock<Mutex<HashMap<PathBuf, Arc<FileRelayWeightsStorage>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The states loaded in this process: the file, the network, both relay weights keys (Ed25519
/// and post-quantum) and the relay list, which is what the crate keys a state by. Loaded once
/// each.
static LOADED: LazyLock<Mutex<Vec<(PathBuf, String)>>> = LazyLock::new(|| Mutex::new(Vec::new()));

fn observer(event: RelayWeightsV2Event) {
    tracing::warn!(event = ?event, "OHTTP relay weights version 2 state");
}

/// Loads, for each network of `networks` with a post-quantum relay weights key, its state from
/// its file in the state directory, once per process for one key and relay list. A file that
/// cannot be opened or read is logged and left out (the crate works from memory).
pub(crate) fn load_states(networks: &OhttpNetworks) {
    let _ = zodl_ohttp_client::set_relay_weights_v2_observer(observer);
    let settings = SETTINGS
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    for network in [Network::Mainnet, Network::Testnet] {
        let (Some(config), Some(setting)) = (networks.get(network), &settings[slot(network)])
        else {
            continue;
        };
        if config.relay_weights_pq_key().is_none() {
            continue;
        }
        let path = storage_path(&setting.dir, network);
        let identity = format!(
            "{}|{}|{}|{}",
            network.as_str(),
            config
                .relay_weights_key()
                .map_or_else(String::new, |key| hex::encode(key.to_bytes())),
            setting.key.text(),
            config
                .relays()
                .iter()
                .map(|r| r.url())
                .collect::<Vec<_>>()
                .join(",")
        );
        let mut loaded = LOADED.lock().unwrap_or_else(PoisonError::into_inner);
        if loaded.iter().any(|(p, id)| *p == path && *id == identity) {
            continue;
        }
        let storage = {
            let mut opened = OPENED.lock().unwrap_or_else(PoisonError::into_inner);
            match opened.get(&path) {
                Some(storage) => Arc::clone(storage),
                None => match FileRelayWeightsStorage::open(&path) {
                    Ok(storage) => {
                        let storage = Arc::new(storage);
                        opened.insert(path.clone(), Arc::clone(&storage));
                        storage
                    }
                    Err(_) => {
                        tracing::warn!(
                            network = network.as_str(),
                            "OHTTP relay weights version 2 state file could not be opened: \
                             working from memory"
                        );
                        continue;
                    }
                },
            }
        };
        let storage: Arc<dyn RelayWeightsStorage> = storage;
        match config.load_relay_weights_v2(network, storage) {
            Ok(found) => {
                tracing::debug!(network = network.as_str(), found = ?found, "OHTTP relay weights version 2 state loaded");
                loaded.push((path, identity));
            }
            Err(refused) => tracing::warn!(
                network = network.as_str(),
                refused = %refused,
                "OHTTP relay weights version 2 state not loaded: working from memory"
            ),
        }
    }
}

/// Takes the version 2 relay weights object the accepted envelope `accepted` carries, when
/// `config` has a post-quantum relay weights key: checked on its own by the crate (both of its
/// signatures, network, relay list, validity at `now`, rollback floor). A refusal is logged by
/// kind; an envelope without an object (policy version 1) changes nothing. The envelope's key
/// stands either way.
pub(crate) fn take(
    config: Option<&OhttpConfig>,
    network: Network,
    accepted: &AcceptedEnvelopeV2,
    now: u64,
) -> bool {
    let Some(config) = config.filter(|c| c.relay_weights_pq_key().is_some()) else {
        return false;
    };
    match config.take_relay_weights_v2_from_envelope_v2_for(network, accepted, now) {
        Ok(_) => true,
        Err(RelayWeightsV2Refused::Absent) => false,
        Err(refused) => {
            tracing::debug!(
                network = network.as_str(),
                refused = %refused,
                "OHTTP relay weights version 2 object not taken"
            );
            false
        }
    }
}

/// Whether a request of the gateway `gateway_host` may go to `relay_url` now: false only for a
/// relay a valid version 2 object excludes (or a URL that is no relay of a network with version
/// 2 relay weights on).
pub(crate) fn relay_permitted(networks: &OhttpNetworks, network: Network, relay_url: &str) -> bool {
    match networks.get(network) {
        Some(config) if config.relay_weights_pq_key().is_some() => {
            config.relay_permitted(relay_url)
        }
        _ => true,
    }
}

#[cfg(test)]
pub(crate) mod tests;
