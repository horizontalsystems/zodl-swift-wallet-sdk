//! Which output an address is paid through, when that output is post-quantum.
//!
//! The wallet's input selector pays a unified address to its Orchard receiver first (its
//! Ironwood one once that is active), then to its Sapling receiver, and only then to its
//! transparent receiver. A unified address holds a single transparent slot, which is either a
//! P2PKH receiver or a post-quantum P2SH receiver, never both. A recipient is therefore paid
//! through a post-quantum output exactly when its address has the post-quantum receiver and no
//! shielded one. Receivers the selector does not know are ignored.
//!
//! Such a payment cannot carry a memo and must be at least the post-quantum dust threshold. The
//! check here reads no wallet and does not say whether NU8 is active.

use zcash_keys::address::Address;
use zcash_protocol::consensus::Parameters;

#[cfg(test)]
mod tests;

/// How the input selector pays a recipient, as far as the post-quantum output is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecipientRoute {
    /// The recipient is a unified address whose only payable receiver is a post-quantum P2SH one.
    PostQuantum,
    /// Any other recipient, and any text that is not an address for `network`.
    Other,
}

/// Classifies `address`, as encoded for `network`.
///
/// It decodes as the payment path does, so whitespace around the address is ignored.
pub(crate) fn recipient_route<P: Parameters>(network: &P, address: &str) -> RecipientRoute {
    match Address::decode(network, address) {
        // ZIP 273 decoding refuses a Sapling (or P2PKH/P2SH) receiver beside a PQ one, so the
        // `!ua.has_sapling()` check is a safeguard.
        Some(Address::Unified(ua))
            if ua.has_pq_p2sh() && !ua.has_orchard() && !ua.has_sapling() =>
        {
            RecipientRoute::PostQuantum
        }
        _ => RecipientRoute::Other,
    }
}
