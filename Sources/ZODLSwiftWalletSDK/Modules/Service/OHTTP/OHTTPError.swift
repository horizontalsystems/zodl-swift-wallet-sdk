//
//  OHTTPError.swift
//  ZODLSwiftWalletSDK
//
//  Errors of the OHTTP (RFC 9458) transport.
//

import Foundation

/// OHTTP-specific errors.
enum OHTTPError: Error {
    case hpkeError(String)
    case binaryHttpError(String)
    case transportError(String)
    case httpStatusError(statusCode: Int, message: String)
    case keyConfigError(String)
    /// The anti-rollback state of the version 2 key-configuration envelope failed: it cannot be read, belongs
    /// to another network, or its storage fails. No key source can give a key until the app repairs the state,
    /// so a key fetch ends at the first such failure (no other relay and no DNS resolver is asked).
    case envelopeStateError(String)
    case responseTooLarge(String)
    /// The sealed request is larger than the relay and the gateway accept; it was not sent.
    case requestTooLarge(String)
}

extension OHTTPError {
    /// How the core's message for a failure of the version 2 envelope's anti-rollback state begins.
    static let envelopeStatePrefix = "version 2 envelope state"

    /// Whether this failure of one key source ends the key fetch: the anti-rollback state refuses every
    /// source alike.
    var endsTheKeyFetch: Bool {
        if case .envelopeStateError = self { return true }
        return false
    }

    /// The error for a failure the shared Rust core reported, by the fixed prefix of its message.
    /// The core's messages never echo request or response content.
    static func native(_ message: String) -> OHTTPError {
        // A response cut off before its final chunk is a transport failure, not a format one.
        if message.hasPrefix("the gateway's answer ended before its final chunk") {
            return .transportError(message)
        }
        if message.hasPrefix("binary HTTP") || message.hasPrefix("the gateway's answer") {
            return .binaryHttpError(message)
        }
        if message.hasPrefix("an answer larger than") {
            return .responseTooLarge(message)
        }
        if message.hasPrefix("sealing failed") {
            return .hpkeError(message)
        }
        if message.hasPrefix(envelopeStatePrefix) {
            return .envelopeStateError(message)
        }
        if message.hasPrefix("key configuration") {
            return .keyConfigError(message)
        }
        return .transportError(message)
    }
}
