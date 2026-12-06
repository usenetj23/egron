import Foundation

/// Asks a server on this Mac which models it offers, the way OpenAI compatible servers answer. Only ever the loopback
/// address, only when asked to.
public enum LocalModelProbe {
    public enum Answer: Sendable, Equatable {
        case models([String])
        case needsKey
        case notAModelServer
    }

    static let maximumBytes = 1_048_576

    public static func ask(port: UInt16) async -> Answer {
        guard let url = URL(string: "http://127.0.0.1:\(port)/v1/models") else { return .notAModelServer }
        let session = URLSession(configuration: .ephemeral, delegate: NoRedirects(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var request = URLRequest(url: url)
        request.timeoutInterval = 3
        guard let (data, response) = try? await session.data(for: request),
              let status = (response as? HTTPURLResponse)?.statusCode else { return .notAModelServer }
        return answer(status: status, data: data)
    }

    static func answer(status: Int, data: Data) -> Answer {
        if status == 401 || status == 403 { return .needsKey }
        guard status == 200, data.count <= maximumBytes,
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let list = root["data"] as? [[String: Any]] else { return .notAModelServer }
        return .models(list.compactMap { ($0["id"] as? String).map { String($0.prefix(200)) } })
    }

    /// A local server must not send the question anywhere else.
    private final class NoRedirects: NSObject, URLSessionTaskDelegate, Sendable {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest) async -> URLRequest? { nil }
    }
}
