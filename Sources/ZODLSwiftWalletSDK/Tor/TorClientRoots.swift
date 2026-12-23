//
//  TorClientRoots.swift
//  ZODLSwiftWalletSDK
//

import Foundation

/// The root ``TorClient`` of each Tor directory in the process, so that a directory has one Tor client.
///
/// Arti holds a state lock on its directory: a second client of the same directory runs read-only beside
/// the first and bootstraps on its own, which costs a full bootstrap and a second set of circuits and
/// background tasks. Every holder of a directory's root therefore gets the same client, and isolates its
/// own traffic with ``TorClient/isolatedClient()``. A root is held weakly here: it is released, and its
/// runtime freed, with its last holder, and the next request for its directory makes a new one.
final class TorClientRoots: @unchecked Sendable {
    static let shared = TorClientRoots()

    private final class Entry {
        weak var client: TorClient?

        init(_ client: TorClient) {
            self.client = client
        }
    }

    private let lock = NSLock()
    private var roots: [String: Entry] = [:]
    private let make: (URL) -> TorClient

    init(make: @escaping (URL) -> TorClient = { TorClient(torDir: $0) }) {
        self.make = make
    }

    /// The root client of `torDir`, made when the directory has none alive.
    func root(for torDir: URL) -> TorClient {
        let key = Self.key(for: torDir)
        return lock.withLock {
            if let live = roots[key]?.client {
                return live
            }
            roots = roots.filter { $0.value.client != nil }
            let client = make(torDir)
            roots[key] = Entry(client)
            return client
        }
    }

    /// The number of directories with a live root, for tests.
    var liveCount: Int {
        lock.withLock { roots.values.filter { $0.client != nil }.count }
    }

    /// Two spellings of one directory (a trailing slash, `.` or `..` components, a symbolic link) are the
    /// same directory. `resolvingSymlinksInPath()` drops a leading `/private` only from a path that
    /// exists, so the key would change once a missing directory is created: the deepest existing parent
    /// is resolved and the missing components appended. Nothing is created.
    static func key(for torDir: URL) -> String {
        var existing = torDir.standardizedFileURL
        var missing: [String] = []
        while existing.path != "/", !FileManager.default.fileExists(atPath: existing.path) {
            missing.insert(existing.lastPathComponent, at: 0)
            existing.deleteLastPathComponent()
        }
        let path = missing.reduce(existing.resolvingSymlinksInPath()) { $0.appendingPathComponent($1) }.path
        return path.count > 1 && path.hasSuffix("/") ? String(path.dropLast()) : path
    }
}

extension TorClient {
    /// The process-wide root client of `torDir` (``TorClientRoots``).
    static func root(for torDir: URL) -> TorClient {
        TorClientRoots.shared.root(for: torDir)
    }
}
