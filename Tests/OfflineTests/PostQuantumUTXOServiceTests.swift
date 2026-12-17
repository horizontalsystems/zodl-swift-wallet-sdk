//
//  PostQuantumUTXOServiceTests.swift
//  OfflineTests
//

import XCTest
@testable import TestUtils
@testable import ZODLSwiftWalletSDK

/// `LightWalletService.getAddressUtxos(_:mode:)` is reached as `fetchUTXOs` is, and refused where `fetchUTXOs` is, and
/// it hands the refresh of post-quantum coins each reply as the server sent it.
final class PostQuantumUTXOServiceTests: XCTestCase {
    private static func request() -> GetAddressUtxosArg {
        var request = GetAddressUtxosArg()
        request.addresses = ["utest1lookupaddress"]
        request.startHeight = 4_726_000
        return request
    }

    private static func postQuantumReply() -> GetAddressUtxosReply {
        var reply = GetAddressUtxosReply()
        reply.address = "utest1lookupaddress"
        reply.txid = Data(repeating: 0x33, count: 32)
        reply.valueZat = 70_000
        reply.height = 4_726_100
        var data = PqOutputData()
        data.format = 0
        data.scheme = 1
        data.commitment = Data(repeating: 0x44, count: 32)
        reply.pq = data
        return reply
    }

    /// The direct service sends the request unchanged and hands back each reply as the server sent it.
    func testDirectServiceDeliversTheRepliesAsSent() async throws {
        let server = try HeightReportingLightwalletd()
        addTeardownBlock { try? server.stop() }
        server.utxoHeights = [10, 11]
        let service = LightWalletGRPCService(endpoint: server.endpoint)
        addTeardownBlock { service.stop() }

        var replies: [GetAddressUtxosReply] = []
        for try await reply in try service.getAddressUtxos(Self.request(), mode: ServiceMode.direct) {
            replies.append(reply)
        }

        XCTAssertEqual(replies.map { $0.height }, [10, 11])
        XCTAssertEqual(replies.map { $0.address }, ["tmExampleTransparentAddress", "tmExampleTransparentAddress"])
        XCTAssertEqual(server.utxoRequests, [Self.request()], "the request reaches the server as the wallet planned it")
    }

    func testDirectServiceRefusesATorMode() throws {
        let service = LightWalletGRPCService(endpoint: LightWalletEndpoint(address: "lwd.example.com", port: 443, secure: true))
        addTeardownBlock { service.stop() }

        XCTAssertThrowsError(try service.getAddressUtxos(Self.request(), mode: ServiceMode.uniqueTor)) { error in
            guard case ZcashError.grpcServiceCalledWithTorMode = error else {
                return XCTFail("Expected grpcServiceCalledWithTorMode, got \(type(of: error)).")
            }
        }
    }

    func testServiceOverTorRefusesTheQueryWhileTorModeIsOn() async throws {
        let endpoint = LightWalletEndpoint(address: "lwd.example.com", port: 443, secure: true)
        let service = LightWalletGRPCServiceOverTor(endpoint: endpoint, tor: TorClient(torDir: FileManager.default.temporaryDirectory))
        service.sdkFlags = SDKFlags(torEnabled: true, exchangeRateEnabled: false)

        do {
            for try await _ in try service.getAddressUtxos(Self.request(), mode: ServiceMode.direct) {}
            XCTFail("a plain gRPC stream must not be opened in Tor mode")
        } catch ZcashError.grpcServiceCalledWithTorMode {
        }
    }

    func testOHTTPServiceSendsTheRequestAndDeliversItsRepliesAsSent() async throws {
        OHTTPTestSupport.installExampleConfiguration()
        let service = LightWalletOHTTPService(
            endpoint: LightWalletEndpoint(address: OHTTPTestSupport.testnetHost, port: 443, secure: true),
            singleCallTimeout: 1000,
            streamingCallTimeout: 1000,
            tor: TorClient(torDir: FileManager.default.temporaryDirectory),
            sdkFlags: SDKFlags(torEnabled: false, exchangeRateEnabled: false)
        )
        service.walletNetwork = .testnet
        let sent = Self.postQuantumReply()
        let asked = AsyncStream<GetAddressUtxosArg>.makeStream()
        service.utxosRPC = { _, request in
            asked.continuation.yield(request)
            asked.continuation.finish()
            return [sent]
        }

        var replies: [GetAddressUtxosReply] = []
        for try await reply in try service.getAddressUtxos(Self.request(), mode: ServiceMode.direct) {
            replies.append(reply)
        }

        XCTAssertEqual(replies, [sent], "the reply keeps its address and post-quantum output data")
        var requests: [GetAddressUtxosArg] = []
        for await request in asked.stream {
            requests.append(request)
        }
        XCTAssertEqual(requests, [Self.request()])
        await service.closeConnections()
    }
}
