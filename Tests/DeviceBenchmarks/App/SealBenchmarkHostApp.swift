import Foundation
import SwiftUI

/// The host of the device benchmark bundle.
///
/// Under XCTest it shows one line and does nothing else: the hosted bundle runs the benchmark. Launched
/// on its own (a device farm's built-in launch/fuzz run, where XCTest cannot attach, e.g. iOS 16 devices
/// driven by a newer Xcode), the DEBUG build runs the benchmark once at launch and writes the same
/// `ZODL_SEAL_BENCH <json>` line to the device log.
@main
struct SealBenchmarkHostApp: App {
    @State private var status = "OHTTP seal benchmark host"

    var body: some Scene {
        WindowGroup {
            Text(status)
                .onAppear(perform: runStandaloneIfNeeded)
        }
    }

    private func runStandaloneIfNeeded() {
#if DEBUG
        let environment = ProcessInfo.processInfo.environment
        guard environment["XCTestConfigurationFilePath"] == nil, environment["XCTestBundlePath"] == nil,
              NSClassFromString("XCTestCase") == nil, !StandaloneRun.started else {
            return
        }
        StandaloneRun.started = true
        status = "running"
        let iterations = Int(Bundle.main.object(forInfoDictionaryKey: "SealBenchIterations") as? String ?? "") ?? 1000
        let envelopeIterations = Int(Bundle.main.object(forInfoDictionaryKey: "EnvelopeBenchIterations") as? String ?? "")
        DispatchQueue.global(qos: .userInitiated).async {
            let line: String
            do {
                let report = try SealBenchmarkRunner.run(iterations: iterations, envelopeIterations: envelopeIterations)
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.sortedKeys]
                line = "ZODL_SEAL_BENCH " + String(decoding: try encoder.encode(report), as: UTF8.self)
            } catch {
                line = "ZODL_SEAL_BENCH_ERROR \(error)"
            }
            // Twice, so one lost or truncated log line does not lose the run.
            NSLog("%@", line)
            NSLog("%@", line)
            DispatchQueue.main.async { status = "done" }
        }
#endif
    }
}

#if DEBUG
private enum StandaloneRun {
    static var started = false
}
#endif
