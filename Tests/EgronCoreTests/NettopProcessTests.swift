import Foundation
import Testing
@testable import EgronCore

@Suite("nettop process") struct NettopProcessTests {
    /// nettop polls its standard input for key presses. An input that is always at end of file makes it spin
    /// on a core and a half; an idle one costs about one percent.
    @Test func monitoringDoesNotSpinTheProcessor() async throws {
        let process = SystemObserverBackend.nettopProcess()
        let output = Pipe()
        process.standardOutput = output
        output.fileHandleForReading.readabilityHandler = { _ = $0.availableData }
        try process.run()
        defer {
            process.terminate()
            output.fileHandleForReading.readabilityHandler = nil
        }
        try await Task.sleep(for: .seconds(4))

        var usage = rusage_info_current()
        let status = withUnsafeMutablePointer(to: &usage) {
            $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) {
                proc_pid_rusage(process.processIdentifier, RUSAGE_INFO_CURRENT, $0)
            }
        }
        try #require(status == 0)
        var timebase = mach_timebase_info_data_t()
        mach_timebase_info(&timebase)
        let seconds = Double(usage.ri_user_time + usage.ri_system_time) * Double(timebase.numer) / Double(timebase.denom) / 1e9
        #expect(process.isRunning)
        #expect(seconds < 1.5, "nettop used \(seconds) s of processor time in 4 s")
    }
}
