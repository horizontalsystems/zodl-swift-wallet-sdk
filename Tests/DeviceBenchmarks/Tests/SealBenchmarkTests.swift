import Foundation
import XCTest
@testable import SealBenchmarkHost

/// Runs the seal benchmark once and publishes the report three ways, so that whatever log a
/// device farm keeps carries it: one `ZODL_SEAL_BENCH <json>` line on stdout and in the device
/// log (NSLog), an XCTest activity of the same name, and a JSON attachment.
final class SealBenchmarkTests: XCTestCase {
    static let marker = "ZODL_SEAL_BENCH"

    func testSealBenchmark() throws {
        let configured = Bundle(for: Self.self).object(forInfoDictionaryKey: "SealBenchIterations") as? String
        let iterations = Int(configured ?? "") ?? 1000
        let envelopeIterations = Int(Bundle(for: Self.self).object(forInfoDictionaryKey: "EnvelopeBenchIterations") as? String ?? "")

        var outcome: Result<SealBenchmarkRunner.Report, Error>?
        let done = expectation(description: "benchmark finished")
        // The SDK's benchmark blocks and must not run on the main thread.
        DispatchQueue.global(qos: .userInitiated).async {
            outcome = Result { try SealBenchmarkRunner.run(iterations: iterations, envelopeIterations: envelopeIterations) }
            done.fulfill()
        }
        wait(for: [done], timeout: 900)

        let report = try XCTUnwrap(outcome).get()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let json = try encoder.encode(report)
        let line = "\(Self.marker) \(String(decoding: json, as: UTF8.self))"

        print(line)
        NSLog("%@", line)
        XCTContext.runActivity(named: line) { activity in
            let attachment = XCTAttachment(data: json, uniformTypeIdentifier: "public.json")
            attachment.name = "seal-bench-\(report.hw).json"
            attachment.lifetime = .keepAlways
            activity.add(attachment)
        }

        for kind in SealBenchmarkRunner.kinds {
            let dist = try XCTUnwrap(report.dist[kind], "missing \(kind)")
            XCTAssertGreaterThan(dist.p50, 0, kind)
            XCTAssertLessThanOrEqual(dist.p50, dist.p95, kind)
            XCTAssertLessThanOrEqual(dist.p95, dist.p99, kind)
        }
    }

    func testNearestRankPercentiles() {
        let dist = SealBenchmarkRunner.distribution(of: (1...100).map(UInt64.init).reversed())

        XCTAssertEqual(dist, .init(p50: 50, p95: 95, p99: 99, max: 100))
        XCTAssertEqual(SealBenchmarkRunner.distribution(of: [7]), .init(p50: 7, p95: 7, p99: 7, max: 7))
    }
}
