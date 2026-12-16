//
//  RedactedRustError.swift
//
//  A failure from the Rust layer that has been classified and stripped of sensitive detail.
//

import Foundation

/// The classification of a Rust-layer failure, mirroring `ErrorKind` in `rust/src/error_report.rs`.
///
/// Raw values are part of the FFI contract. An unrecognised value decodes to ``unclassified``
/// rather than failing, so a Rust layer that gained a kind still works against an older SDK.
public enum RustErrorKind: UInt32, Equatable {
    case unclassified = 0
    case scanRequired = 1
    case insufficientFunds = 2
    /// The requested amount is negative or out of the representable range, is below the
    /// smallest amount a post-quantum output may carry, or is zero for a recipient paid only
    /// through a transparent output (transparent, TEX or post-quantum-only unified address).
    case invalidAmount = 3
    case invalidRecipient = 4
    case invalidMemo = 5
    case invalidPaymentRequest = 6
    case accountNotFound = 7
    case accountCannotSpend = 8
    case keyNotAvailable = 9
    case noSupportedReceivers = 10
    case proposalNotSupported = 11
    case builderFailed = 12
    case dataSourceFailed = 13
    case noteSelectionFailed = 14
    case changeSelectionFailed = 15
    case commitmentTreeFailed = 16
    case proposalInvalid = 17
    case expiryHeightInvalid = 18
    case balanceOverflow = 19
    case noteMismatch = 20
    /// The wallet has not scanned to a height it can anchor the proposal on — "scan further,
    /// then retry", where every other proposal failure is `proposalInvalid`.
    case anchorNotFound = 21
    case transactionTooLarge = 22
    case transparentMemo = 23
    /// The account reached its gap limit of single-use addresses.
    case gapLimitReached = 24
    /// The account is not derived from a seed, so no seed can derive its post-quantum receivers.
    case quantumSafeAccountNotSeedDerived = 25
    /// The seed given for the account's post-quantum receivers is not the one the account was
    /// derived from.
    case quantumSafeSeedMismatch = 26
    /// The account's post-quantum keys could not be set up or derived: `provisionQuantumSafeReceivers` found the account
    /// still without a receiver with a registered spending key after librustzcash's setup, or, when a transaction that
    /// spends a post-quantum coin is created, librustzcash refused to derive the key that signs for it. The second case is not
    /// expected in practice: librustzcash refuses only a seed outside the ZIP 32 length range there, and that seed is
    /// reported as `quantumSafeSeedMismatch` first.
    case quantumSafeDerivationRefused = 27
    /// The wallet has no post-quantum receiver of the account left to issue an address from: the account's
    /// post-quantum receivers must be set up from its seed first.
    case quantumSafeReceiversNotProvisioned = 28
    /// Every post-quantum receiver of the account's issue window is already used, so the wallet has none left to issue
    /// as the account's post-quantum address.
    case quantumSafeAddressWindowFull = 29
    /// The account's post-quantum receiver at external index 0, which the move to Quantum Safe pays, is not stored.
    case pqTransferNoReceiver = 30
    /// The move leaves change, which returns as an Ironwood note, but the account has no Ironwood receiver for it.
    case pqTransferNoIronwoodReceiver = 31
    /// What the move pays, after the fee, is below the smallest amount a post-quantum output may carry.
    case pqPaymentBelowDustThreshold = 32
    /// A shielded source of the move cannot give the requested value, or holds notes that are not spendable yet.
    case pqTransferInsufficientSource = 33
    /// The move asked for an exact value from the legacy transparent source, which can give only everything.
    case pqTransferExactLegacyUnsupported = 34
    /// The move would leave legacy transparent funds behind that are worth moving.
    case shieldingIncomplete = 35
    /// NU8 is not active at the next block, and the move needs a version 7 transaction.
    case incompatibleTxVersion = 36
    /// The transaction spends post-quantum coins, which are signed with keys derived from the wallet's seed, and the call passed
    /// no seed.
    case quantumSafeSeedRequired = 37
    /// A transaction of a server's reply to a post-quantum history request cannot be parsed, or is longer than the
    /// largest block. Nothing of the reply was stored.
    case pqHistoryTransactionInvalid = 38
    /// The transaction would exceed a shielded action limit of ZIP 218, so no block could include it. Paying in several
    /// smaller transactions, or consolidating small notes first, spends fewer notes in each.
    case shieldedActionLimitExceeded = 39

    init(ffiValue: UInt32) {
        self = RustErrorKind(rawValue: ffiValue) ?? .unclassified
    }
}

/// A Rust-layer failure whose message has been redacted at the FFI boundary.
///
/// This type is the certificate of redaction, not just a container. ``ZcashError``'s
/// `errorDescription` renders an associated value only when its type is `RedactedRustError`, so
/// the raw strings returned by `lastErrorMessage(fallback:)` cannot reach a submitted error
/// report by construction rather than by review. Values are produced only by
/// `ZcashRustBackend.lastErrorReport(fallback:)`, which reads them from
/// `zcashlc_take_last_error_report`.
public struct RedactedRustError: Equatable, CustomStringConvertible {
    /// The condition, for callers that need to branch rather than display.
    public let kind: RustErrorKind

    /// Carries no amount, address, note identifier or txid, and is safe to submit off-device.
    public let message: String

    /// The spendable balance. Set only when ``kind`` is ``RustErrorKind/insufficientFunds``.
    ///
    /// Amounts are deliberately NOT redacted: they exist for the wallet to render to the user
    /// whose balance they describe, and they never enter ``message``.
    public let available: Zatoshi?

    /// The amount needed including the fee. Set only when ``kind`` is
    /// ``RustErrorKind/insufficientFunds``.
    public let required: Zatoshi?

    public init(kind: RustErrorKind, message: String, available: Zatoshi? = nil, required: Zatoshi? = nil) {
        self.kind = kind
        self.message = message
        self.available = available
        self.required = required
    }

    public var description: String { message }
}
