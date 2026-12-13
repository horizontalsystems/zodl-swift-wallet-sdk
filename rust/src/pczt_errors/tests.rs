//! Tests for the typed PCZT errors and how they cross the FFI.

use super::*;
use crate::pczt_validation_tests::a_validation_error;

#[test]
fn an_invalid_pczt_says_the_pczt_is_invalid() {
    let error = InvalidPcztError::from(a_validation_error());
    assert!(
        error.to_string().starts_with("the PCZT is invalid: "),
        "unexpected message: {error}"
    );
}

#[test]
fn a_creation_failure_other_than_a_post_quantum_receiver_keeps_its_message() {
    let crossing = PcztCreationError::Wallet("the wallet failed").into_ffi_error();
    assert!(crossing.downcast_ref::<ClassifiedError>().is_none());
    assert_eq!(
        crossing.to_string(),
        "Error creating PCZT from single-step proposal: the wallet failed"
    );
}
