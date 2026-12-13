//
//  WalletSeed.swift
//  ZODLSwiftWalletSDK
//

import Foundation

/// A wallet's BIP 39 seed, held in memory the SDK owns and wipes when the seed is released, and
/// redacted in every textual representation.
///
/// The bytes live in memory this object owns, never in a Swift array that could be copied and left
/// behind. ``withBytes(_:)`` and ``withBytesAsync(_:)`` lend them out as a temporary array, wiped as
/// soon as the call returns, for the SDK calls that take `[UInt8]`.
///
/// ``init(bytes:)`` copies the bytes, so the caller drops or wipes its own array. The type takes no
/// part in equality.
public final class WalletSeed: Undescribable, @unchecked Sendable {
    // Safe to share across threads: `storage` is written only in `init` and `deinit`.
    private let storage: UnsafeMutableRawBufferPointer

    /// Copies `bytes` into wipeable storage. The caller drops or wipes its own array.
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
