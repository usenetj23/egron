import Foundation

public enum ControlError: Error, LocalizedError {
    case socket(String), notRunning, badReply

    public var errorDescription: String? {
        switch self {
        case .socket(let reason): "The control socket failed: \(reason)"
        case .notRunning: "Egron is not running, or its command line access is turned off in Settings."
        case .badReply: "Egron sent a reply that could not be read."
        }
    }
}

private enum ControlWire {
    static let maximumRequest = 4_096
    static let maximumReply = 16 * 1_048_576

    static func address(_ path: String) throws -> sockaddr_un {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else { throw ControlError.socket("the path is too long") }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        return address
    }

    static func open() throws -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ControlError.socket(String(cString: strerror(errno))) }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        return fd
    }

    static func withAddress(_ address: inout sockaddr_un, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Int32) -> Int32 {
        withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
    }

    /// One line (without its newline), or everything up to the end of the stream.
    static func readLine(_ fd: Int32, limit: Int) -> Data {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4_096)
        while data.count <= limit {
            let count = read(fd, &buffer, buffer.count)
            guard count > 0 else { break }
            data.append(contentsOf: buffer[0..<count])
            if let end = data.firstIndex(of: 0x0A) { return data.prefix(upTo: end) }
        }
        return data
    }

    static func writeLine(_ data: Data, to fd: Int32) {
        var out = data
        out.append(0x0A)
        out.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                let count = write(fd, raw.baseAddress! + sent, raw.count - sent)
                guard count > 0 else { return }
                sent += count
            }
        }
    }
}

/// A unix socket only this user can open, answering one JSON request per connection.
public final class ControlServer: @unchecked Sendable {
    public typealias Handler = @Sendable (ControlRequest, @escaping @Sendable (ControlResponse) -> Void) -> Void

    private let path: String
    private let queue = DispatchQueue(label: "egron.control")
    private let lock = NSLock()
    private var source: DispatchSourceRead?

    public init(path: String, handler: @escaping Handler) throws {
        self.path = path
        var address = try ControlWire.address(path)
        let fd = try ControlWire.open()
        unlink(path)
        // Narrowed before listen, so there is no window in which another user could connect. Not through umask:
        // that is shared by the whole process and would break files other threads create meanwhile.
        let bound = ControlWire.withAddress(&address) { bind(fd, $0, $1) }
        guard bound == 0, chmod(path, 0o600) == 0, listen(fd, 4) == 0 else {
            let reason = String(cString: strerror(errno))
            close(fd)
            throw ControlError.socket(reason)
        }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { Self.serve(fd, handler) }
        source.setCancelHandler { close(fd) }
        source.resume()
        self.source = source
    }

    public func stop() {
        lock.withLock {
            guard let source else { return }
            source.cancel()
            self.source = nil
            unlink(path)
        }
        queue.sync {}
    }

    private static func serve(_ listener: Int32, _ handler: Handler) {
        let fd = accept(listener, nil, nil)
        guard fd >= 0 else { return }
        var uid = uid_t(), gid = gid_t()
        guard getpeereid(fd, &uid, &gid) == 0, uid == getuid(),
              let request = try? JSONDecoder().decode(ControlRequest.self, from: ControlWire.readLine(fd, limit: ControlWire.maximumRequest))
        else { close(fd); return }
        handler(request) { response in
            // The caller answers from the main thread; a client that does not read must not hold it up.
            DispatchQueue.global(qos: .utility).async {
                if let data = try? JSONEncoder().encode(response) { ControlWire.writeLine(data, to: fd) }
                close(fd)
            }
        }
    }
}

public enum ControlClient {
    public static func send(_ request: ControlRequest, to path: String) throws -> ControlResponse {
        var address = try ControlWire.address(path)
        let fd = try ControlWire.open()
        defer { close(fd) }
        guard ControlWire.withAddress(&address, { connect(fd, $0, $1) }) == 0 else { throw ControlError.notRunning }
        ControlWire.writeLine(try JSONEncoder().encode(request), to: fd)
        let reply = ControlWire.readLine(fd, limit: ControlWire.maximumReply)
        guard let response = try? JSONDecoder().decode(ControlResponse.self, from: reply) else { throw ControlError.badReply }
        return response
    }

    /// Where the app listens, inside this user's data folder.
    public static var defaultPath: String {
        Store.defaultURL().deletingLastPathComponent().appendingPathComponent("egronctl.sock").path
    }
}
