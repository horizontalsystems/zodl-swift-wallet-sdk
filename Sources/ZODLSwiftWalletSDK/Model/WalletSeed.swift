//
//  WalletSeed.swift
//  ZODLSwiftWalletSDK
//

import Foundation

/// A wallet's BIP 39 seed, held in memory the SDK owns and wipes when the seed is released, and
/// redacted in every textual representation.
///
/// The bytes live in memory this object owns, never in a Swift array that could be copied and left
/// behind. The SDK hands them to librustzcash only for the length of a call, as a temporary copy it
/// wipes afterwards, and nothing public reads them back.
///
/// ``init(bytes:)`` copies the bytes and does not wipe them, so the caller's array stays in memory
/// until the caller overwrites it. The type takes no part in equality.
public final class WalletSeed: Undescribable, @unchecked Sendable {
    // Safe to share across threads: `storage` is written only in `init` and `deinit`.
    private let storage: UnsafeMutableRawBufferPointer

    /// Copies `bytes` into wipeable storage. It does not wipe `bytes`: the caller's array stays in
    /// memory until the caller overwrites it.
    public init(bytes: [UInt8]) {
        storage = bytes.withUnsafeBytes { buffer in
            let copy = UnsafeMutableRawBufferPointer.allocate(byteCount: buffer.count, alignment: 1)
            copy.copyMemory(from: buffer)
            return copy
        }
    }

    /// Copies `bytes` into wipeable storage. The caller wipes its own copy.
    init(copying bytes: UnsafeRawBufferPointer) {
        storage = UnsafeMutableRawBufferPointer.allocate(byteCount: bytes.count, alignment: 1)
        storage.copyMemory(from: bytes)
    }

    deinit {
        Self.wipe(storage)
        storage.deallocate()
    }

    var count: Int { storage.count }

    // The two `withBytes` methods below are how the SDK lends the seed to calls that take `[UInt8]`.

    /// Calls `body` with a temporary copy of the seed, which is wiped when `body` returns.
    ///
    /// A callee that keeps the array keeps its own copy, which this cannot wipe; the SDK calls
    /// this is used for (wallet preparation, key derivation) pass it on to the rust layer and
    /// drop it.
    func withBytesAsync<T>(_ body: ([UInt8]) async throws -> T) async rethrows -> T {
        var bytes = [UInt8](storage)
        defer { bytes.withUnsafeMutableBytes { Self.wipe($0) } }
        return try await body(bytes)
    }

    /// The synchronous form of ``withBytesAsync(_:)``.
    func withBytes<T>(_ body: ([UInt8]) throws -> T) rethrows -> T {
        var bytes = [UInt8](storage)
        defer { bytes.withUnsafeMutableBytes { Self.wipe($0) } }
        return try body(bytes)
    }

    /// Zeroes `buffer` with `memset_s`, which the compiler may not elide.
    private static func wipe(_ buffer: UnsafeMutableRawBufferPointer) {
        guard let base = buffer.baseAddress, !buffer.isEmpty else { return }
        _ = memset_s(base, buffer.count, 0, buffer.count)
    }
}
