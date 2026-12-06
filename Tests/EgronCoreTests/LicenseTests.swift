import Foundation
import Testing
@testable import EgronCore

/// Answers the requests of one `URLSession` with canned HTTP responses (test transport only) and records them.
final class PolarTestTransport: URLProtocol {
    struct Reply { var status: Int; var body: String }
    private static let lock = NSLock()
    nonisolated(unsafe) private static var replies: [String: Reply] = [:]
    nonisolated(unsafe) private static var recorded: [(path: String, body: [String: Any])] = []

    static func set(_ path: String, _ status: Int, _ body: String = "") { lock.withLock { replies[path] = Reply(status: status, body: body) } }
    static func reset() { lock.withLock { replies = [:]; recorded = [] } }
    static var requests: [(path: String, body: [String: Any])] { lock.withLock { recorded } }

    static func session() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [PolarTestTransport.self]
        return URLSession(configuration: config)
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        let path = request.url?.path ?? ""
        var bodyData = request.httpBody
        if bodyData == nil, let stream = request.httpBodyStream {
            stream.open(); defer { stream.close() }
            var data = Data(); var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable { let n = stream.read(&buffer, maxLength: buffer.count); if n <= 0 { break }; data.append(buffer, count: n) }
            bodyData = data
        }
        let json = bodyData.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
        let reply = Self.lock.withLock { () -> Reply? in
            Self.recorded.append((path, json))
            return Self.replies[path]
        }
        guard let reply else { client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet)); return }
        let response = HTTPURLResponse(url: request.url!, statusCode: reply.status, httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(reply.body.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
}

@Suite("Polar license service", .serialized) struct PolarLicenseServiceTests {
    let service = PolarLicenseService(organizationID: "org-1", session: PolarTestTransport.session())
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    static let granted = #"{"display_key":"****-AB12","status":"granted","customer":{"email":"buyer@example.com"}}"#

    init() { PolarTestTransport.reset() }

    @Test func activateSendsKeyOrganizationAndLabel() async throws {
        PolarTestTransport.set("/v1/customer-portal/license-keys/activate", 200,
                               #"{"id":"act-1","label":"Studio Mac","license_key":\#(Self.granted)}"#)
        let record = try await service.activate(key: "EGRON-KEY", deviceLabel: "Studio Mac", now: now)
        #expect(record.activationID == "act-1" && record.displayKey == "****-AB12" && record.customerEmail == "buyer@example.com")
        #expect(record.deviceLabel == "Studio Mac" && record.lastValidatedAt == now)
        let sent = try #require(PolarTestTransport.requests.first)
        #expect(sent.body["key"] as? String == "EGRON-KEY" && sent.body["organization_id"] as? String == "org-1" && sent.body["label"] as? String == "Studio Mac")
    }

    @Test func activateMapsErrors() async {
        PolarTestTransport.set("/v1/customer-portal/license-keys/activate", 404, #"{"error":"ResourceNotFound","detail":"Not found"}"#)
        await #expect(throws: LicenseError.invalidKey) { try await service.activate(key: "x", deviceLabel: "Mac", now: now) }
        PolarTestTransport.set("/v1/customer-portal/license-keys/activate", 403, #"{"error":"NotPermitted","detail":"Activation limit reached"}"#)
        await #expect(throws: LicenseError.notPermitted("Activation limit reached")) { try await service.activate(key: "x", deviceLabel: "Mac", now: now) }
        PolarTestTransport.set("/v1/customer-portal/license-keys/activate", 422, #"{"detail":[{"msg":"bad"}]}"#)
        await #expect(throws: LicenseError.rejected("")) { try await service.activate(key: "x", deviceLabel: "Mac", now: now) }
        PolarTestTransport.set("/v1/customer-portal/license-keys/activate", 503)
        await #expect(throws: LicenseError.server(503)) { try await service.activate(key: "x", deviceLabel: "Mac", now: now) }
    }

    @Test func unreachableIsTransient() async {
        do { _ = try await service.activate(key: "x", deviceLabel: "Mac", now: now); Issue.record("expected failure") }
        catch { #expect(error.isTransient) }
    }

    @Test func validateSendsActivationAndRefreshesRecord() async throws {
        PolarTestTransport.set("/v1/customer-portal/license-keys/validate", 200, Self.granted)
        let old = LicenseRecord(key: "K", displayKey: "old", activationID: "act-1", deviceLabel: "Mac", customerEmail: nil,
                                activatedAt: now.addingTimeInterval(-1000), lastValidatedAt: now.addingTimeInterval(-1000))
        let updated = try await service.validate(old, now: now)
        #expect(updated.lastValidatedAt == now && updated.displayKey == "****-AB12" && updated.customerEmail == "buyer@example.com")
        #expect(PolarTestTransport.requests.first?.body["activation_id"] as? String == "act-1")
        PolarTestTransport.set("/v1/customer-portal/license-keys/validate", 404, #"{"error":"ResourceNotFound","detail":"Not found"}"#)
        await #expect(throws: LicenseError.invalidKey) { try await service.validate(old, now: now) }
    }

    @Test func deactivateTreatsMissingActivationAsDone() async throws {
        let record = LicenseRecord(key: "K", displayKey: "d", activationID: "act-1", deviceLabel: "Mac", customerEmail: nil, activatedAt: now, lastValidatedAt: now)
        PolarTestTransport.set("/v1/customer-portal/license-keys/deactivate", 204)
        try await service.deactivate(record)
        PolarTestTransport.set("/v1/customer-portal/license-keys/deactivate", 404, #"{"error":"ResourceNotFound","detail":"Not found"}"#)
        try await service.deactivate(record)
        PolarTestTransport.set("/v1/customer-portal/license-keys/deactivate", 500)
        await #expect(throws: LicenseError.server(500)) { try await service.deactivate(record) }
    }
}
