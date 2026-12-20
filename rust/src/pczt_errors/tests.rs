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

#[test]
fn a_transaction_over_a_zip_218_limit_is_classified_when_a_pczt_is_created() {
    use std::convert::Infallible;

    use zcash_client_backend::proposal::ProposalError;
    use zcash_protocol::zip218::ShieldedCounts;

    use crate::error_report::ErrorKind;

    type TestError = WalletError<Infallible, Infallible, Infallible, Infallible, Infallible, u32>;

    let exceeded = ShieldedCounts::new(0, 0, 4_321, 0, 0)
        .check_transaction_limits()
        .unwrap_err();
    let mapped = pczt_creation_error(TestError::Proposal(
        ProposalError::ShieldedActionLimitExceeded(exceeded),
    ));

    let crossing = mapped.into_ffi_error();
    let classified = crossing
        .downcast_ref::<ClassifiedError>()
        .expect("the refusal is classified");
    assert_eq!(classified.kind(), ErrorKind::ShieldedActionLimitExceeded);
    assert!(!crossing.to_string().contains("4321"));

    // Any other proposal failure stays unclassified.
    let other = pczt_creation_error(TestError::Proposal(ProposalError::RequestTotalInvalid));
    assert!(matches!(other, PcztCreationError::Wallet(_)));
}
