//! The activation heights of a custom network, in the activation order that librustzcash's
//! [`LocalNetwork`] keeps.

use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, UPGRADES_IN_ORDER},
    local_consensus::{ActivationOrderError, LocalNetwork},
};

/// Returns the local network that activates the network upgrades of `heights` that have a height:
/// one [`LocalNetwork::new`] step per such upgrade, in upgrade order.
///
/// An upgrade without a height activates together with the next upgrade, in activation order,
/// that has one. An upgrade after the last one with a height never activates. The order of
/// `heights` does not matter.
///
/// # Errors
///
/// The [`ActivationOrderError`] of the first step that cannot be taken:
/// [`ActivationOrderError::HeightBelowEarlierUpgrade`] when an upgrade's height is below the
/// height of an earlier upgrade, and [`ActivationOrderError::AlreadyActivates`] when `heights`
/// gives one upgrade two heights.
pub(crate) fn local_network_from_heights(
    heights: &[(NetworkUpgrade, Option<BlockHeight>)],
) -> Result<LocalNetwork, ActivationOrderError> {
    let steps: Vec<(NetworkUpgrade, BlockHeight)> = UPGRADES_IN_ORDER
        .iter()
        .flat_map(|upgrade| {
            heights
                .iter()
                .filter(move |(named, _)| named == upgrade)
                .filter_map(move |(_, height)| height.map(|height| (*upgrade, height)))
        })
        .collect();
    LocalNetwork::new(&steps)
}

#[cfg(test)]
mod tests {
    use zcash_protocol::consensus::Parameters;

    use super::*;

    fn h(height: u32) -> BlockHeight {
        BlockHeight::from_u32(height)
    }

    /// Of the upgrades the FFI takes, only Sapling (at 1) and NU5 (at 100) have a height.
    /// Overwinter activates with Sapling, Blossom through NU5 activate with NU5, and every upgrade
    /// after NU5 never activates.
    #[test]
    fn local_network_from_heights_fills_a_skipped_upgrade_with_the_next_height() {
        let network = local_network_from_heights(&[
            (NetworkUpgrade::Overwinter, None),
            (NetworkUpgrade::Sapling, Some(h(1))),
            (NetworkUpgrade::Blossom, None),
            (NetworkUpgrade::Heartwood, None),
            (NetworkUpgrade::Canopy, None),
            (NetworkUpgrade::Nu5, Some(h(100))),
            (NetworkUpgrade::Nu6, None),
            (NetworkUpgrade::Nu6_1, None),
            (NetworkUpgrade::Nu6_2, None),
            (NetworkUpgrade::Nu6_3, None),
            (NetworkUpgrade::Nu7, None),
            (NetworkUpgrade::Nu8, None),
        ])
        .expect("heights that do not go backwards are taken");

        for upgrade in [NetworkUpgrade::Overwinter, NetworkUpgrade::Sapling] {
            assert_eq!(network.activation_height(upgrade), Some(h(1)), "{upgrade}");
        }
        for upgrade in [
            NetworkUpgrade::Blossom,
            NetworkUpgrade::Heartwood,
            NetworkUpgrade::Canopy,
            NetworkUpgrade::Nu5,
        ] {
            assert_eq!(
                network.activation_height(upgrade),
                Some(h(100)),
                "{upgrade}"
            );
        }
        let after_nu5 = UPGRADES_IN_ORDER
            .iter()
            .skip_while(|upgrade| **upgrade != NetworkUpgrade::Nu5)
            .skip(1);
        for upgrade in after_nu5 {
            assert_eq!(network.activation_height(*upgrade), None, "{upgrade}");
        }
    }

    /// NU6 at 50 is below NU5 at 100, an earlier upgrade, so the heights are refused.
    #[test]
    fn local_network_from_heights_refuses_heights_that_go_backwards() {
        assert_eq!(
            local_network_from_heights(&[
                (NetworkUpgrade::Nu5, Some(h(100))),
                (NetworkUpgrade::Nu6, Some(h(50))),
            ]),
            Err(ActivationOrderError::HeightBelowEarlierUpgrade {
                upgrade: NetworkUpgrade::Nu6,
                height: h(50),
                earlier_upgrade: NetworkUpgrade::Nu5,
                earlier_height: h(100),
            })
        );
    }
}
