//
//  Error+AddressFreeDescription.swift
//  ZODLSwiftWalletSDK
//
//  The one rule for logging an error of a request that named the wallet's addresses, shared by the post-quantum history
//  and the post-quantum coin refresh so the two cannot drift apart.

import Foundation

extension Error {
    /// A description of this error for a log line that names no address: the code and the fixed message of a
    /// `ZcashError`, the own text of a `PostQuantumUTXOError`, which carries only the rust layer's redacted message, and
    /// only the type of any other error, whose text, such as a server's reply, may repeat the addresses it was asked
    /// about.
    var addressFreeDescription: String {
        if let zcashError = self as? ZcashError {
            return "\(zcashError.code.rawValue) \(zcashError.message)"
        }
        if let postQuantumError = self as? PostQuantumUTXOError {
            return postQuantumError.logDescription
        }
        return "error_type=\(String(describing: type(of: self)))"
    }
}
