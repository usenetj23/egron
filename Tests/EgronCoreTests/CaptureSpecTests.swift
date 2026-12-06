import Foundation
import Testing
@testable import EgronCore

@Suite("Capture filter") struct CaptureSpecTests {
    @Test func buildsOneClausePerFieldAndJoinsThem() throws {
        let spec = CaptureSpec(interface: "en0",
                               transports: .init(values: "tcp, udp"),
                               hosts: .init(values: "192.0.2.1, 10.1.2.3/8"),
                               macs: .init(values: "E8:2A:EA:44:55:66"),
                               ports: .init(values: "443, 8000-8010", negated: true))
        #expect(try spec.filterExpression() ==
                "(tcp or udp) and (host 192.0.2.1 or net 10.0.0.0/8) and (ether host e8:2a:ea:44:55:66) and not (port 443 or portrange 8000-8010)")
    }

    @Test func anEmptySpecCapturesEverything() throws {
        #expect(try CaptureSpec().filterExpression() == "")
    }

    @Test(arguments: [
        CaptureSpec(transports: .init(values: "tcp; rm -rf /")),
        CaptureSpec(networks: .init(values: "ipx")),
        CaptureSpec(hosts: .init(values: "example.com")),
        CaptureSpec(hosts: .init(values: "192.0.2.1) or (port 1")),
        CaptureSpec(ports: .init(values: "0")),
        CaptureSpec(ports: .init(values: "9-3")),
        CaptureSpec(interface: "en0", macs: .init(values: "zz:zz:zz:zz:zz:zz")),
        CaptureSpec(interface: "en0; id"),
        CaptureSpec(seconds: 0),
        CaptureSpec(seconds: 7200),
        CaptureSpec(maxPackets: -1),
        CaptureSpec(snaplen: -1),
    ])
    func refusesWhatTcpdumpShouldNotBeGiven(_ spec: CaptureSpec) {
        #expect(throws: CaptureSpec.Invalid.self) { try spec.validate() }
    }

    @Test func macAddressesNeedARealInterface() {
        #expect(throws: CaptureSpec.Invalid.macNeedsInterface) {
            try CaptureSpec(macs: .init(values: "e8:2a:ea:44:55:66")).validate()
        }
    }

    @Test func theCommandCarriesTheLimits() throws {
        let spec = CaptureSpec(interface: "en0", seconds: 5, maxPackets: 100, snaplen: 96, ports: .init(values: "53"))
        let shell = try LiveCapture.shellCommand(spec: spec, path: "/tmp/a b.pcap", user: "ana", stopFile: "/tmp/stop")
        #expect(shell.hasPrefix("tcpdump -q -U -Z 'ana' -i en0 -c 100 -s 96 -w '/tmp/a b.pcap' '(port 53)'"))
        #expect(shell.contains("[ ! -e '/tmp/stop' ]"))
    }

    @Test func readsTheCountersTcpdumpPrints() {
        let text = "tcpdump: listening on en0\r37 packets captured\r52 packets received by filter\r3 packets dropped by kernel"
        #expect(LiveCapture.droppedPackets(in: text) == 3)
        #expect(LiveCapture.droppedPackets(in: "nothing here") == nil)
    }
}
