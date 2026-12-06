import EgronCore
import Foundation

// The command line side of the control socket; the running app does the work.
guard let request = ControlRequest(arguments: Array(CommandLine.arguments.dropFirst())) else {
    FileHandle.standardError.write(Data((ControlRequest.usage + "\n").utf8))
    exit(64)
}
do {
    let response = try ControlClient.send(request, to: ControlClient.defaultPath)
    (response.ok ? FileHandle.standardOutput : FileHandle.standardError).write(Data((response.output + "\n").utf8))
    exit(response.ok ? 0 : 1)
} catch {
    FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
    exit(1)
}
