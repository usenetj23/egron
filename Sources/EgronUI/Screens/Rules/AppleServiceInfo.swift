import Foundation
import EgronCore

/// What Apple's own background-service domains are for.
///
/// Short notes, written for Egron, on the hosts Apple lists as used by macOS and its services.
/// The rule inspector shows them in its "Information" section next to a rule that covers them.
struct AppleServiceInfo {

    /// One catalog entry: the domains it explains and what those connections do.
    struct Entry: Hashable {
        let domains: [String]
        let text: String
    }

    static let entries: [Entry] = [
        Entry(domains: ["albert.apple.com"],
              text: "Device activation, used during setup and when macOS is installed or updated."),
        Entry(domains: ["api.apple-cloudkit.com"],
              text: "Notarization checks: Gatekeeper asks here whether an app you open was notarized by Apple."),
        Entry(domains: ["app-site-association.cdn-apple.com", "app-site-association.networking.apple"],
              text: "Associated domains, which let an app open its own website links (universal links), plus Handoff, App Clips and single sign-on."),
        Entry(domains: ["appleid.apple.com", "appleid.cdn-apple.com"],
              text: "Signing in with an Apple Account in System Settings."),
        Entry(domains: ["audiocontentdownload.apple.com"],
              text: "Extra sounds and loops for GarageBand."),
        Entry(domains: ["axm-adm-enroll.apple.com"],
              text: "Enrolling this Mac in device management (MDM)."),
        Entry(domains: ["axm-adm-mdm.apple.com"],
              text: "Receiving device management commands on a managed Mac."),
        Entry(domains: ["axm-adm-scep.apple.com"],
              text: "Requesting the certificate a managed Mac uses for device management."),
        Entry(domains: ["axm-app.apple.com"],
              text: "App and device management on a managed Mac."),
        Entry(domains: ["bpapi.apple.com", "cssubmissions.apple.com", "fba.apple.com"],
              text: "Beta software sign-in and Feedback Assistant reports."),
        Entry(domains: ["captive.apple.com"],
              text: "Connectivity check: finds out whether the network works and whether a sign-in page (captive portal) is in the way."),
        Entry(domains: ["certs.apple.com", "crl.apple.com", "ocsp.apple.com", "ocsp2.apple.com", "valid.apple.com"],
              text: "Certificate revocation and validity checks for Apple's own servers."),
        Entry(domains: ["configuration.apple.com"],
              text: "Rosetta 2 updates."),
        Entry(domains: ["deviceenrollment.apple.com"],
              text: "Provisional enrollment of a managed Mac through Automated Device Enrollment."),
        Entry(domains: ["deviceservices-external.apple.com"],
              text: "Device management services on a managed Mac."),
        Entry(domains: ["devimages-cdn.apple.com", "download.developer.apple.com"],
              text: "Extra components for Xcode, such as simulators and platform support."),
        Entry(domains: ["diagassets.apple.com"],
              text: "Hardware diagnostics."),
        Entry(domains: ["doh.dns.apple.com"],
              text: "Encrypted DNS lookups (DNS over HTTPS)."),
        Entry(domains: ["gdmf.apple.com"],
              text: "Software update catalog, including updates that a management server schedules."),
        Entry(domains: ["gg.apple.com", "gs.apple.com", "humb.apple.com", "static.ips.apple.com", "tbsc.apple.com"],
              text: "Checking and personalizing macOS updates, and installing or updating the system."),
        Entry(domains: ["gsa.apple.com", "idmsa.apple.com"],
              text: "Apple Account authentication."),
        Entry(domains: ["guzzoni.apple.com", "smoot.apple.com"],
              text: "Siri, dictation and search suggestions in Apple apps."),
        Entry(domains: ["identity.apple.com"],
              text: "Push certificates for device management on a managed Mac."),
        Entry(domains: ["ig.apple.com", "skl.apple.com", "swcdn.apple.com", "swdist.apple.com", "swdownload.apple.com", "swscan.apple.com"],
              text: "Finding and downloading macOS updates."),
        Entry(domains: ["iprofiles.apple.com"],
              text: "Enrollment profiles from Apple School Manager or Apple Business Manager."),
        Entry(domains: ["apps.apple.com", "itunes.apple.com", "mzstatic.com"],
              text: "App Store, Books and iTunes Store content, and app updates from the App Store."),
        Entry(domains: ["lcdn-locator.apple.com", "lcdn-registration.apple.com", "serverstatus.apple.com", "suconfig.apple.com", "xp-cdn.apple.com"],
              text: "Content Caching: finding, registering, configuring and reporting on a local cache of Apple downloads."),
        Entry(domains: ["mdmenrollment.apple.com", "vpp.itunes.apple.com"],
              text: "Used by management servers, not by this Mac: enrollment profiles, device lookup and app license assignment."),
        Entry(domains: ["mesu.apple.com"],
              text: "Software update availability."),
        Entry(domains: ["oscdn.apple.com", "osrecovery.apple.com"],
              text: "Installing or restoring macOS from Recovery."),
        Entry(domains: ["play.itunes.apple.com", "s.mzstatic.com", "ws.school.apple.com", "ws-ee-maidsvc.icloud.com"],
              text: "Classroom and Schoolwork on school-managed Macs."),
        Entry(domains: ["playgrounds-assets-cdn.apple.com", "playgrounds-cdn.apple.com"],
              text: "Extra content for Swift Playgrounds."),
        Entry(domains: ["ppq.apple.com"],
              text: "Validation of in-house enterprise apps."),
        Entry(domains: ["time-macos.apple.com", "time.apple.com"],
              text: "Setting the clock (network time)."),
        Entry(domains: ["updates-http.cdn-apple.com", "updates.cdn-apple.com", "xp.apple.com"],
              text: "Update downloads and update analytics for apps and macOS."),
        Entry(domains: ["appattest.apple.com"],
              text: "App Attest: proving to a developer's server that an app instance is genuine."),
        Entry(domains: ["apple-cloudkit.com", "cdn-apple.com", "gc.apple.com", "icloud.apple.com"],
              text: "iCloud services."),
        Entry(domains: ["iwork.apple.com"],
              text: "Pages, Numbers and Keynote documents in iCloud."),
        Entry(domains: ["push.apple.com"],
              text: "Push notifications."),
        Entry(domains: ["mask-api.icloud.com"],
              text: "iCloud Private Relay."),
    ]

    /// Entries relevant to a rule:
    /// - an Apple-services rule (the background-services matcher) covers the whole catalog;
    /// - a rule naming a host or domain shows the entries for domains falling under it.
    static func infos(matching rule: Rule) -> [Entry] {
        if case .appleServices = rule.condition.app { return entries }
        guard let named = ruleServerName(rule) else { return [] }
        return entries.filter { entry in
            entry.domains.contains { fallsUnder($0, named) }
        }
    }

    private static func ruleServerName(_ rule: Rule) -> String? {
        switch rule.condition.server {
        case .host(let host): return host.lowercased()
        case .domain(let domain): return domain.lowercased()
        case .any, .cidr: return nil
        }
    }

    /// True when `entryDomain` is `ruleDomain` itself or a subdomain of it.
    private static func fallsUnder(_ entryDomain: String, _ ruleDomain: String) -> Bool {
        entryDomain == ruleDomain || entryDomain.hasSuffix("." + ruleDomain)
    }
}