//! Which relays a key-configuration fetch goes through on a network with version 2 relay
//! weights (`zodl-ohttp-client`, `docs/relay-weights.md` and `INTEGRATION.md`, section 2), for
//! the transport that does its own I/O:
//!
//! - [`key_sources`]: the relays in the order to try them. With the post-quantum relay weights
//!   key it is the crate's own order (`OhttpConfig::signed_config_sources`: no excluded relay,
//!   the first drawn at random among the relays above weight 0, those of weight 0 last);
//!   without it the list order, the stable relay first, as before.
//! - [`weights_only_sources`]: the relays to ask for the relay weights object alone after a key
//!   fetch whose source gave no valid object, while the newest object is missing or in the last
//!   quarter of its validity (the crate's `Client` asks up to two, each for at most 2 s).
//!   Never an excluded relay or one of weight 0.
//!
//! Whether the last accepted envelope of a network gave a valid object is kept here
//! ([`note_envelope`], [`supplied`]): one flag per network, nothing about a request.

use std::sync::atomic::{AtomicBool, Ordering};

use zodl_ohttp_client::{Network, OhttpConfig, RelayWeightsStatus, SignedConfigUrlRule};

/// How far ahead an object held but not valid yet is looked for ([`weights_only_sources`]): an
/// object is signed with its validity starting at most a few minutes ahead.
const HELD_LOOKAHEAD_SECS: u64 = 15 * 60;

/// Per network (mainnet, testnet): the last accepted version 2 envelope gave a relay weights
/// object that was taken (or is the one held).
static SUPPLIED: [AtomicBool; 2] = [AtomicBool::new(false), AtomicBool::new(false)];

fn slot(network: Network) -> usize {
    match network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
    }
}

/// Records whether the version 2 envelope just accepted for `network` gave a valid object.
pub(crate) fn note_envelope(network: Network, supplied: bool) {
    SUPPLIED[slot(network)].store(supplied, Ordering::Relaxed);
}

/// Whether the last accepted version 2 envelope of `network` gave a valid object.
pub(crate) fn supplied(network: Network) -> bool {
    SUPPLIED[slot(network)].load(Ordering::Relaxed)
}

/// The relays of `config` to fetch the signed key configuration through, in the order to try
/// them (module documentation). Each is still checked with `relay_permitted` right before its
/// fetch.
pub(crate) fn key_sources(config: &OhttpConfig, rule: SignedConfigUrlRule) -> Vec<String> {
    let listed = || {
        config
            .relays()
            .iter()
            .map(|relay| relay.url().to_owned())
            .collect::<Vec<_>>()
    };
    if config.relay_weights_pq_key().is_none() {
        return listed();
    }
    match config.signed_config_sources(rule) {
        Ok(sources) => sources
            .into_iter()
            .filter_map(|source| source.relay_urls.into_iter().next())
            .collect(),
        // Relays that all give one envelope URL: those not excluded, in list order.
        Err(_) => listed()
            .into_iter()
            .filter(|relay| config.relay_permitted(relay))
            .collect(),
    }
}

/// The relays of `config` to ask for the version 2 relay weights object alone at `now` (Unix
/// seconds), in list order, after a key fetch whose envelope did or did not give a valid object
/// (`supplied`): none when it did, when version 2 relay weights are off, or while the newest
/// object held is not yet in the last quarter of its validity. The caller asks at most two of
/// them.
pub(crate) fn weights_only_sources(config: &OhttpConfig, supplied: bool, now: u64) -> Vec<String> {
    if supplied || config.relay_weights_pq_key().is_none() {
        return Vec::new();
    }
    let in_force = match config.relay_weights_at(now) {
        RelayWeightsStatus::Block(held) => Some(held),
        _ => None,
    };
    // The crate's rule looks at the newest object held, which may be one that is not valid yet
    // (it is not exposed): an object that comes into force within `HELD_LOOKAHEAD_SECS` counts.
    let newest = match config.relay_weights_at(now.saturating_add(HELD_LOOKAHEAD_SECS)) {
        RelayWeightsStatus::Block(held) => Some(held),
        _ => None,
    };
    if let Some(held) = newest.as_ref().or(in_force.as_ref()) {
        let span = held.not_after().saturating_sub(held.not_before());
        if now < held.not_after().saturating_sub(span / 4) {
            return Vec::new();
        }
    }
    let weights = in_force.map(|held| held.weights());
    config
        .relays()
        .iter()
        .enumerate()
        .filter(|(i, relay)| {
            config.relay_permitted(relay.url())
                && weights
                    .as_ref()
                    .is_none_or(|weights| weights.get(*i).is_some_and(|weight| *weight > 0))
        })
        .map(|(_, relay)| relay.url().to_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{ExpandedSigningKey, MlDsa87, Seed};
    use zodl_ohttp_client::OhttpConfigParams;

    const RELAYS: [&str; 3] = [
        "https://relay-a.sources.example/relay",
        "https://relay-b.sources.example/relay",
        "https://relay-c.sources.example/relay",
    ];
    const RULE: SignedConfigUrlRule = SignedConfigUrlRule::ReplaceRelaySuffix;

    fn config(weights_v2: bool) -> OhttpConfig {
        let config = OhttpConfig::new(OhttpConfigParams {
            gateway_host: "ohttp-gateway-sources.example",
            relay_url: &RELAYS.join(","),
            keys_dns_name: "sources.ohttp-keys.example",
            // The public keys of RFC 8032, section 7.1, TEST 1 and TEST 3.
            signing_pubkey: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        })
        .unwrap()
        .with_relay_weights_key("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
        .unwrap();
        if !weights_v2 {
            return config;
        }
        let key = ExpandedSigningKey::<MlDsa87>::from_seed(&Seed::from([0x5c; 32]));
        config
            .with_relay_weights_pq_key(1, &hex::encode(key.verifying_key().encode()))
            .unwrap()
    }

    #[test]
    fn without_the_post_quantum_key_the_sources_are_the_list_in_order() {
        assert_eq!(key_sources(&config(false), RULE), RELAYS);
        assert!(weights_only_sources(&config(false), false, 1_800_000_000).is_empty());
    }

    #[test]
    fn with_the_post_quantum_key_the_sources_are_the_crates_draw() {
        let config = config(true);
        let mut firsts = std::collections::HashSet::new();
        for _ in 0..200 {
            let sources = key_sources(&config, RULE);
            // Every relay once (no object excludes any), whatever the order.
            let mut sorted = sources.clone();
            sorted.sort();
            assert_eq!(sorted, RELAYS);
            firsts.insert(sources[0].clone());
        }
        // The first source is drawn: not always the stable relay.
        assert!(firsts.len() > 1, "{firsts:?}");
    }

    #[test]
    fn the_object_alone_is_looked_for_only_while_one_is_due() {
        let config = config(true);
        // No object in force and the envelope gave none: every relay may be asked.
        assert_eq!(weights_only_sources(&config, false, 1_800_000_000), RELAYS);
        // The envelope gave a valid one: nothing more is asked.
        assert!(weights_only_sources(&config, true, 1_800_000_000).is_empty());
    }
}
