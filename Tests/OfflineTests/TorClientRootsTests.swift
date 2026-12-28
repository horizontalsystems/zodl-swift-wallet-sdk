//
//  TorClientRootsTests.swift
//  ZODLSwiftWalletSDK
//
//  One Tor client per Tor directory in the process.
//

import Foundation
import os
import XCTest
@testable import ZODLSwiftWalletSDK

final class TorClientRootsTests: XCTestCase {
    func testOneDirectoryHasOneRootClient() throws {
        let roots = TorClientRoots()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let first = roots.root(for: directory)
        let again = roots.root(for: directory)
        let otherSpelling = roots.root(for: URL(fileURLWithPath: "\(directory.path)/./"))
        XCTAssertTrue(first === again)
        XCTAssertTrue(first === otherSpelling, "two spellings of one directory are one directory")

        let other = roots.root(for: directory.appendingPathComponent("other", isDirectory: true))
        XCTAssertFalse(first === other, "another directory has a client of its own")
        XCTAssertEqual(roots.liveCount, 2)
        withExtendedLifetime([first, again, otherSpelling, other]) {}
    }

    func testARootIsReleasedWithItsLastHolder() throws {
        let roots = TorClientRoots()
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        weak var released: TorClient?
        do {
            let held = roots.root(for: directory)
            released = held
            XCTAssertEqual(roots.liveCount, 1)
        }
        XCTAssertNil(released, "the registry does not keep a root alive")
        XCTAssertEqual(roots.liveCount, 0)
        let next = roots.root(for: directory)
        XCTAssertEqual(roots.liveCount, 1)
        withExtendedLifetime(next) {}
    }

    func testTheProcessRootIsSharedByTheSynchronizerAndTheMigration() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let synchronizerClient = TorClient.root(for: directory)
        let migrationClient = TorClient.root(for: directory)
        XCTAssertTrue(synchronizerClient === migrationClient)
    }

    /// `resolvingSymlinksInPath()` drops a leading `/private` only from a path that exists; the key must not
    /// change when the directory appears between two lookups.
    func testTheKeyOfAPrivatePathDoesNotChangeOnceTheDirectoryExists() throws {
        let base = URL(fileURLWithPath: "/private/var/tmp", isDirectory: true)
        guard FileManager.default.isWritableFile(atPath: base.path) else {
            throw XCTSkip("no writable /private/var/tmp here")
        }
        let parent = base.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: parent) }
        let directory = parent.appendingPathComponent("tor", isDirectory: true)
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path))

        let roots = TorClientRoots()
        let first = roots.root(for: directory)
        XCTAssertFalse(FileManager.default.fileExists(atPath: directory.path), "a lookup creates nothing")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let again = roots.root(for: directory)
        XCTAssertTrue(first === again, "one directory has one root, before and after it exists")
        XCTAssertEqual(TorClientRoots.key(for: directory), TorClientRoots.key(for: parent.appendingPathComponent("tor")))
        XCTAssertEqual(roots.liveCount, 1)
        withExtendedLifetime([first, again]) {}
    }
}
