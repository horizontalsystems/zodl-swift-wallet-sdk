use std::ffi::CString;

use zcash_address::{
    ToAddress, ZcashAddress,
    unified::{self, Encoding},
};
use zcash_protocol::consensus::{MAIN_NETWORK, NetworkType, TEST_NETWORK};

use super::{RecipientRoute, recipient_route};
use crate::{NETWORK_ID_MAINNET, NETWORK_ID_TESTNET};

/// The post-quantum-only address the Swift tests use on testnet.
const SWIFT_TESTNET_FIXTURE: &str = "tutest1tl5hjynp4f4xnuu46qrg6mk5vd8n9aq2ghusycfzasxpp3eztuqllnanlm8nqquga6ezyd0j7vly0d0cjchsr4qy";
/// The post-quantum-only address the Swift tests use on mainnet.
const SWIFT_MAINNET_FIXTURE: &str =
    "tu1uqdefjld3tddgknxqtey0q9mgy5wssn0gfhmd669wuwcejr8ne04xfm3a9upkvgfgp9tpaq6n2rys0wd7su3q5n6";

fn pq_receiver() -> unified::Uitem<unified::Receiver> {
    unified::Uitem::Data(unified::Receiver::PqP2sh(
        unified::PqP2shReceiver::from_parts(unified::PqScheme::BONSAI, [0x5A; 32]),
    ))
}

fn encode(network: NetworkType, items: Vec<unified::Uitem<unified::Receiver>>) -> String {
    unified::Address::try_from_items(unified::Revision::R2, items)
        .expect("the receivers are valid together at revision 2")
        .encode(&network)
}

fn post_quantum_only(network: NetworkType) -> String {
    encode(network, vec![pq_receiver()])
}

fn orchard_only(network: NetworkType) -> String {
    encode(
        network,
        vec![unified::Uitem::Data(unified::Receiver::Orchard([7; 43]))],
    )
}

fn networks() -> [(NetworkType, u32); 2] {
    [
        (NetworkType::Test, NETWORK_ID_TESTNET),
        (NetworkType::Main, NETWORK_ID_MAINNET),
    ]
}

fn route(network: NetworkType, address: &str) -> RecipientRoute {
    match network {
        NetworkType::Main => recipient_route(&MAIN_NETWORK, address),
        _ => recipient_route(&TEST_NETWORK, address),
    }
}

#[test]
fn a_post_quantum_only_address_is_paid_through_a_post_quantum_output() {
    for (network, _) in networks() {
        let address = post_quantum_only(network);
        assert_eq!(route(network, &address), RecipientRoute::PostQuantum);
    }
}

#[test]
fn an_orchard_receiver_beside_the_post_quantum_one_is_paid_instead() {
    for (network, _) in networks() {
        let address = encode(
            network,
            vec![
                unified::Uitem::Data(unified::Receiver::Orchard([7; 43])),
                pq_receiver(),
            ],
        );
        assert_eq!(route(network, &address), RecipientRoute::Other);
    }
}

#[test]
fn addresses_without_a_post_quantum_receiver_are_paid_otherwise() {
    for (network, _) in networks() {
        let sapling = ZcashAddress::from_sapling(network, [3; 43]).encode();
        let p2pkh = ZcashAddress::from_transparent_p2pkh(network, [4; 20]).encode();
        let p2sh = ZcashAddress::from_transparent_p2sh(network, [5; 20]).encode();
        let tex = ZcashAddress::from_tex(network, [6; 20]).encode();
        for address in [orchard_only(network), sapling, p2pkh, p2sh, tex] {
            assert_eq!(route(network, &address), RecipientRoute::Other);
        }
    }
}

#[test]
fn a_post_quantum_only_address_for_another_network_is_paid_otherwise() {
    let testnet = post_quantum_only(NetworkType::Test);
    let mainnet = post_quantum_only(NetworkType::Main);
    assert_eq!(route(NetworkType::Main, &testnet), RecipientRoute::Other);
    assert_eq!(route(NetworkType::Test, &mainnet), RecipientRoute::Other);
}

#[test]
fn text_that_is_not_an_address_is_paid_otherwise() {
    for (network, _) in networks() {
        for text in ["", "not an address"] {
            assert_eq!(route(network, text), RecipientRoute::Other);
        }
    }
}

/// The payment path decodes with `ZcashAddress`, which ignores whitespace around an address, so
/// the detector answers for the padded text as the payment is routed.
#[test]
fn whitespace_around_a_post_quantum_only_address_is_ignored_as_the_payment_path_does() {
    for (network, _) in networks() {
        let address = post_quantum_only(network);
        let padded = format!(" \t{address}\n ");
        assert_eq!(route(network, &padded), RecipientRoute::PostQuantum);
        assert_eq!(
            crate::pool_selection::recipient(&padded, "test").expect("the padded text decodes"),
            crate::pool_selection::recipient(&address, "test").expect("the text decodes"),
        );
    }
}

#[test]
fn an_unknown_receiver_beside_the_post_quantum_one_is_still_post_quantum() {
    for (network, _) in networks() {
        let address = encode(
            network,
            vec![
                pq_receiver(),
                unified::Uitem::Data(unified::Receiver::Unknown {
                    typecode: 0x7FFF,
                    data: vec![1, 2, 3],
                }),
            ],
        );
        assert_eq!(route(network, &address), RecipientRoute::PostQuantum);
    }
}

#[test]
fn the_swift_fixtures_are_post_quantum_only() {
    assert_eq!(
        recipient_route(&TEST_NETWORK, SWIFT_TESTNET_FIXTURE),
        RecipientRoute::PostQuantum
    );
    assert_eq!(
        recipient_route(&MAIN_NETWORK, SWIFT_MAINNET_FIXTURE),
        RecipientRoute::PostQuantum
    );
}

#[test]
fn the_ffi_answers_as_the_route() {
    let ask = |text: &str, network_id: u32| {
        let c = CString::new(text).expect("no interior NUL");
        unsafe {
            crate::derivation::zcashlc_is_post_quantum_transparent_address(c.as_ptr(), network_id)
        }
    };
    assert!(ask(
        &post_quantum_only(NetworkType::Test),
        NETWORK_ID_TESTNET
    ));
    assert!(!ask(&orchard_only(NetworkType::Test), NETWORK_ID_TESTNET));
    assert!(!ask("garbage", NETWORK_ID_TESTNET));
    assert!(!ask(
        &post_quantum_only(NetworkType::Test),
        NETWORK_ID_MAINNET
    ));
}

mod payments;
