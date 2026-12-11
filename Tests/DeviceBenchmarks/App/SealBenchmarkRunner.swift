#if DEBUG
import Foundation
@testable import ZODLSwiftWalletSDK

/// On a device: the time to seal one 2 KiB request, classic inline, hybrid (0x0051)
/// inline, hybrid with a prepared sender context (the pooled path) and the preparation itself.
///
/// Two measurements over the SDK's `OHTTPNative.sealBenchmark` (its own fixed test keys; no
/// network, no pool or network key is touched):
/// - `loop`: one call with `iterations` sealings per kind back to back (the Rust tight loop),
///   p50 and p95 as the SDK reports them;
/// - `dist`: `iterations` calls of one sealing per kind, so every sample is kept and p50, p95 and
///   p99 come from the full distribution (key parsing and the other kinds run between samples,
///   closer to a request in an app than a hot loop).
enum SealBenchmarkRunner {
    /// Nanoseconds, nearest rank.
    struct Distribution: Codable, Equatable {
        let p50: UInt64
        let p95: UInt64
        let p99: UInt64
        let max: UInt64
    }

    struct Report: Codable {
        /// Report format.
        let v: Int
        /// Hardware identifier, for example `iPhone10,1`.
        let hw: String
        let os: String
        let n: Int
        /// Thermal state before and after (0 nominal ... 3 critical).
        let thermal: [Int]
        /// p50 and p95 of the tight loop, per kind.
        let loop: [String: [UInt64]]
        /// Full distribution of single sealings, per kind.
        let dist: [String: Distribution]
        /// The version 2 envelope benchmark, run first (so that its first acceptance is the first
        /// use of the verification code in the process); nil when it was not run.
        let envelope: EnvelopeReport?
    }

    /// The version 2 envelope benchmark (`OHTTPNative.envelopeV2Benchmark`), nanoseconds.
    struct EnvelopeReport: Codable {
        /// The first acceptance in the process, no state file (a cold start without a cached envelope).
        let firstAccept: UInt64
        /// Openings of the envelope, both signatures verified.
        let verify: Distribution
        /// Acceptances with no state file: keys parsed, verified, state read and written (fsync, rename), key selected.
        let coldAccept: Distribution
        /// Acceptances over the state file a previous acceptance of the same envelope left (an app restart).
        let restartAccept: Distribution
        let envelopeBytes: UInt64
        let verifyIterations: UInt64
        let acceptIterations: UInt64
    }

    /// Runs the envelope benchmark with scratch files under Application Support (app-private, as the SDK's state).
    static func runEnvelope(verifyIterations: Int, acceptIterations: Int) throws -> EnvelopeReport {
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        let values = try OHTTPNative.envelopeV2Benchmark(
            directory: support,
            verifyIterations: UInt32(Swift.max(1, Swift.min(verifyIterations, 10_000))),
            acceptIterations: UInt32(Swift.max(1, Swift.min(acceptIterations, 1_000)))
        )
        func dist(_ at: Int) -> Distribution {
            Distribution(p50: values[at], p95: values[at + 1], p99: values[at + 2], max: values[at + 3])
        }
        return EnvelopeReport(
            firstAccept: values[0],
            verify: dist(1),
            coldAccept: dist(5),
            restartAccept: dist(9),
            envelopeBytes: values[13],
            verifyIterations: values[14],
            acceptIterations: values[15]
        )
    }

    static let kinds = ["classic_inline", "hybrid_inline", "hybrid_pooled", "hybrid_prepare"]

    /// Blocks for the whole run; never call it on the main thread.
    static func run(iterations: Int, envelopeIterations: Int? = nil, envelopeAcceptIterations: Int = 50) throws -> Report {
        let count = Swift.max(1, Swift.min(iterations, 10_000))
        let thermalBefore = ProcessInfo.processInfo.thermalState.rawValue
        let envelope = try envelopeIterations.map {
            try runEnvelope(verifyIterations: $0, acceptIterations: envelopeAcceptIterations)
        }

        // Warm-up: first-use costs (page faults, lazy statics) stay out of the samples.
        _ = try OHTTPNative.sealBenchmark(iterations: 20)

        let loopTimings = try OHTTPNative.sealBenchmark(iterations: UInt32(count))
        var loop: [String: [UInt64]] = [:]
        for (index, kind) in kinds.enumerated() {
            loop[kind] = [loopTimings[2 * index], loopTimings[2 * index + 1]]
        }

        var samples = Array(repeating: [UInt64](), count: kinds.count)
        for index in samples.indices {
            samples[index].reserveCapacity(count)
        }
        for _ in 0..<count {
            // With one iteration, each kind's p50 is its only sample.
            let single = try OHTTPNative.sealBenchmark(iterations: 1)
            for index in kinds.indices {
                samples[index].append(single[2 * index])
            }
        }
        var dist: [String: Distribution] = [:]
        for (index, kind) in kinds.enumerated() {
            dist[kind] = distribution(of: samples[index])
        }

        return Report(
            v: 2,
            hw: hardwareIdentifier(),
            os: ProcessInfo.processInfo.operatingSystemVersionString,
            n: count,
            thermal: [thermalBefore, ProcessInfo.processInfo.thermalState.rawValue],
            loop: loop,
            dist: dist,
            envelope: envelope
        )
    }

    /// Nearest-rank percentiles, the same rule as the SDK's Rust benchmark.
    static func distribution(of samples: [UInt64]) -> Distribution {
        let sorted = samples.sorted()
        func at(_ percent: Int) -> UInt64 {
            let rank = (sorted.count * percent + 99) / 100
            return sorted[Swift.max(rank - 1, 0)]
        }
        return Distribution(p50: at(50), p95: at(95), p99: at(99), max: sorted.last ?? 0)
    }

    private static func hardwareIdentifier() -> String {
        var info = utsname()
        uname(&info)
        return withUnsafeBytes(of: &info.machine) { buffer in
            String(decoding: buffer.prefix { $0 != 0 }, as: UTF8.self)
        }
    }
}
#endif
