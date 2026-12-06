//! Builds Resources/Trackers/trackers.json from the Exodus Privacy tracker list (ODbL 1.0).
//!
//! Each pick must be one of the tracker's network signature hosts or a parent domain of one of them, so every
//! domain in the output is taken from Exodus. Company, category and `needed` are our annotations.
//!
//! Never pick a domain that also serves a sign-in, update, payment or AI service, or the vendor's own dashboard:
//! where a vendor's sign-in shares its domain, pick only the collector hosts Exodus lists, or leave the vendor out.
//! TrackerListTests checks a set of such hosts.
//!
//! Usage:
//!   curl -o exodus.json https://reports.exodus-privacy.eu.org/api/trackers
//!   cargo run --release --manifest-path scripts/build-trackers/Cargo.toml -- exodus.json Resources/Trackers/trackers.json

use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::process::exit;

struct Pick {
    id: u32,
    name: &'static str,
    company: &'static str,
    category: &'static str,
    domains: &'static [&'static str],
    needed: bool,
}

// exodus id, tracker name, company, category, domains, needed
const PICKS: &[Pick] = &[
    Pick { id: 48, name: "Google Analytics", company: "Google", category: "analytics", domains: &["google-analytics.com"], needed: false },
    Pick { id: 49, name: "Firebase Analytics", company: "Google", category: "analytics", domains: &["firebaselogging-pa.googleapis.com"], needed: false },
    Pick { id: 27, name: "Crashlytics", company: "Google", category: "crashReporting", domains: &["crashlytics.com"], needed: false },
    Pick { id: 5, name: "DoubleClick", company: "Google", category: "advertising", domains: &["2mdn.net", "doubleclick.net", "doubleclick.com"], needed: false },
    Pick { id: 312, name: "AdMob", company: "Google", category: "advertising", domains: &["googlesyndication.com", "mobileads.google.com"], needed: false },
    Pick { id: 105, name: "Google Tag Manager", company: "Google", category: "analytics", domains: &["googletagmanager.com", "googletagservices.com"], needed: false },
    Pick { id: 26, name: "HockeyApp", company: "Microsoft", category: "crashReporting", domains: &["hockeyapp.net"], needed: false },
    Pick { id: 43, name: "Adobe Analytics", company: "Adobe", category: "analytics", domains: &["omtrdc.net"], needed: false },
    Pick { id: 40, name: "Adobe Audience Manager", company: "Adobe", category: "advertising", domains: &["demdex.net"], needed: false },
    Pick { id: 125, name: "Amplitude", company: "Amplitude", category: "analytics", domains: &["api.amplitude.com"], needed: false },
    Pick { id: 118, name: "Mixpanel", company: "Mixpanel", category: "analytics", domains: &["api.mixpanel.com", "decide.mixpanel.com", "switchboard.mixpanel.com"], needed: false },
    Pick { id: 62, name: "Segment", company: "Twilio", category: "analytics", domains: &["api.segment.io"], needed: false },
    Pick { id: 130, name: "New Relic", company: "New Relic", category: "analytics", domains: &["mobile-collector.newrelic.com", "js-agent.newrelic.com", "nr-data.net"], needed: false },
    Pick { id: 194, name: "AppDynamics", company: "Cisco", category: "analytics", domains: &["eum-appdynamics.com"], needed: false },
    Pick { id: 72, name: "AppLovin", company: "AppLovin", category: "advertising", domains: &["applvn.com"], needed: false },
    Pick { id: 127, name: "Kochava", company: "Kochava", category: "analytics", domains: &["control.kochava.com", "kvinit-prod.api.kochava.com"], needed: false },
    Pick { id: 260, name: "Singular", company: "Singular", category: "analytics", domains: &["apsalar.com"], needed: false },
    Pick { id: 25, name: "Flurry", company: "Yahoo", category: "analytics", domains: &["flurry.com"], needed: false },
    Pick { id: 16, name: "Localytics", company: "Upland Software", category: "analytics", domains: &["analytics.localytics.com", "profile.localytics.com"], needed: false },
    Pick { id: 174, name: "CleverTap", company: "CleverTap", category: "analytics", domains: &["wzrkt.com"], needed: false },
    Pick { id: 268, name: "MoEngage", company: "MoEngage", category: "analytics", domains: &["apiv2.moengage.com"], needed: false },
    Pick { id: 140, name: "AppMetrica", company: "Yandex", category: "analytics", domains: &["appmetrica.yandex.com", "report.appmetrica.yandex.net", "analytics.mobile.yandex.net", "mc.yandex.ru"], needed: false },
    Pick { id: 119, name: "Umeng", company: "Alibaba", category: "analytics", domains: &["alog.umeng.com", "alogs.umeng.com", "ar.umeng.com", "oc.umeng.com", "uop.umeng.com"], needed: false },
    Pick { id: 190, name: "Bugly", company: "Tencent", category: "crashReporting", domains: &["bugly.qq.com"], needed: false },
    Pick { id: 293, name: "TalkingData", company: "TalkingData", category: "analytics", domains: &["xdrig.com"], needed: false },
    Pick { id: 95, name: "Amazon Mobile Analytics", company: "Amazon", category: "analytics", domains: &["mobileanalytics.us-east-1.amazonaws.com"], needed: false },
    Pick { id: 133, name: "Quantcast", company: "Quantcast", category: "advertising", domains: &["quantcast.net"], needed: false },
    Pick { id: 267, name: "Chartbeat", company: "Chartbeat", category: "analytics", domains: &["chartbeat.net"], needed: false },
    Pick { id: 31, name: "AT Internet", company: "Piano", category: "analytics", domains: &["ati-host.net"], needed: false },
    Pick { id: 197, name: "INFOnline", company: "INFOnline", category: "analytics", domains: &["ioam.de"], needed: false },
    Pick { id: 227, name: "Gemius", company: "Gemius", category: "analytics", domains: &["gemius.pl"], needed: false },
    Pick { id: 202, name: "Conviva", company: "Conviva", category: "analytics", domains: &["cws.conviva.com"], needed: false },
    Pick { id: 129, name: "Webtrends", company: "Webtrends", category: "analytics", domains: &["dc.webtrends.com"], needed: false },
    Pick { id: 3, name: "Salesforce Audience Studio", company: "Salesforce", category: "advertising", domains: &["krxd.net"], needed: false },
    Pick { id: 153, name: "Oracle BlueKai", company: "Oracle", category: "advertising", domains: &["tags.bluekai.com", "stags.bluekai.com"], needed: false },
    Pick { id: 61, name: "Moat", company: "Oracle", category: "advertising", domains: &["moatads.com"], needed: false },
    Pick { id: 265, name: "Lotame", company: "Lotame", category: "advertising", domains: &["crwdcntrl.net"], needed: false },
    Pick { id: 218, name: "Integral Ad Science", company: "Integral Ad Science", category: "advertising", domains: &["adsafeprotected.com", "iasds01.com"], needed: false },
    Pick { id: 15, name: "Xandr", company: "Microsoft", category: "advertising", domains: &["adnxs.com"], needed: false },
    Pick { id: 145, name: "Magnite", company: "Magnite", category: "advertising", domains: &["ads.rubiconproject.com", "fastlane.rubiconproject.com", "optimized-by.rubiconproject.com", "pixel.rubiconproject.com", "stats.aws.rubiconproject.com", "tap2-cdn.rubiconproject.com", "video-ads.rubiconproject.com"], needed: false },
    Pick { id: 236, name: "PubMatic", company: "PubMatic", category: "advertising", domains: &["ads.pubmatic.com", "aktrack.pubmatic.com", "gads.pubmatic.com", "image2.pubmatic.com", "simage2.pubmatic.com"], needed: false },
    Pick { id: 210, name: "OpenX", company: "OpenX", category: "advertising", domains: &["openx.net"], needed: false },
    Pick { id: 157, name: "Adform", company: "Adform", category: "advertising", domains: &["adform.net", "adformdsp.net"], needed: false },
    Pick { id: 22, name: "Sizmek", company: "Amazon", category: "advertising", domains: &["serving-sys.com"], needed: false },
    Pick { id: 6, name: "Weborama", company: "Weborama", category: "advertising", domains: &["weborama.net"], needed: false },
    Pick { id: 121, name: "Unity Ads", company: "Unity", category: "advertising", domains: &["unityads.unity3d.com", "api.uca.cloud.unity3d.com", "config.uca.cloud.unity3d.com", "stats.unity3d.com"], needed: false },
    Pick { id: 110, name: "ironSource Ads", company: "Unity", category: "advertising", domains: &["supersonicads.com", "ssacdn.com"], needed: false },
    Pick { id: 169, name: "Vungle", company: "Liftoff", category: "advertising", domains: &["api.vungle.com", "ads.api.vungle.com", "bd.vungle.com", "cdn-lb.vungle.com", "data.vungle.com", "ingest.vungle.com", "ssl.vungle.com", "v.vungle.com"], needed: false },
    Pick { id: 199, name: "Tapjoy", company: "Unity", category: "advertising", domains: &["tapjoyads.com"], needed: false },
    Pick { id: 90, name: "AdColony", company: "Digital Turbine", category: "advertising", domains: &["adc3-launch.adcolony.com", "ads30.adcolony.com", "androidads20.adcolony.com", "androidads21.adcolony.com", "androidads23.adcolony.com", "events3alt.adcolony.com", "wd.adcolony.com"], needed: false },
    Pick { id: 104, name: "Fyber", company: "Digital Turbine", category: "advertising", domains: &["adproxy.fyber.com", "banner.fyber.com", "engine.fyber.com", "interstitial.fyber.com", "mbe-cdn.fyber.com", "offer.fyber.com", "tracker.fyber.com", "video.fyber.com", "video-interstitial-assets-cdn.fyber.com"], needed: false },
    Pick { id: 106, name: "InMobi", company: "InMobi", category: "advertising", domains: &["w.inmobi.com", "config.inmobi.com", "config-ltvp.inmobi.com", "inmobicdn.net"], needed: false },
    Pick { id: 35, name: "MoPub", company: "AppLovin", category: "advertising", domains: &["mopub.com"], needed: false },
    Pick { id: 34, name: "Ogury", company: "Ogury", category: "advertising", domains: &["presage.io"], needed: false },
    Pick { id: 83, name: "Smaato", company: "Verve Group", category: "advertising", domains: &["smaato.net"], needed: false },
    Pick { id: 200, name: "Mintegral", company: "Mobvista", category: "advertising", domains: &["rayjump.com"], needed: false },
    Pick { id: 162, name: "Appodeal", company: "Appodeal", category: "advertising", domains: &["appodealx.com"], needed: false },
    Pick { id: 195, name: "Start.io", company: "Start.io", category: "advertising", domains: &["startappservice.com", "startappnetwork.com"], needed: false },
    Pick { id: 181, name: "Foursquare Pilgrim", company: "Foursquare", category: "location", domains: &["sdk.foursquare.com"], needed: false },
    Pick { id: 12, name: "AppsFlyer", company: "AppsFlyer", category: "analytics", domains: &[], needed: false },
    Pick { id: 52, name: "Adjust", company: "AppLovin", category: "analytics", domains: &[], needed: false },
    Pick { id: 17, name: "Braze", company: "Braze", category: "analytics", domains: &[], needed: false },
    Pick { id: 32, name: "Tealium", company: "Tealium", category: "analytics", domains: &[], needed: false },
    Pick { id: 300, name: "Heap", company: "Contentsquare", category: "analytics", domains: &[], needed: false },
    Pick { id: 56, name: "comScore", company: "comScore", category: "analytics", domains: &[], needed: false },
    Pick { id: 170, name: "Criteo", company: "Criteo", category: "advertising", domains: &[], needed: false },
    Pick { id: 173, name: "Taboola", company: "Taboola", category: "advertising", domains: &[], needed: false },
    Pick { id: 11, name: "Outbrain", company: "Outbrain", category: "advertising", domains: &[], needed: false },
    Pick { id: 230, name: "Teads", company: "Teads", category: "advertising", domains: &[], needed: false },
    Pick { id: 53, name: "Chartboost", company: "Chartboost", category: "advertising", domains: &[], needed: false },
    Pick { id: 57, name: "Cuebiq", company: "Cuebiq", category: "location", domains: &[], needed: false },
    Pick { id: 193, name: "OneSignal", company: "OneSignal", category: "messaging", domains: &["onesignal.com"], needed: true },
    Pick { id: 123, name: "Airship", company: "Airship", category: "messaging", domains: &["device-api.urbanairship.com"], needed: true },
    Pick { id: 167, name: "Branch", company: "Branch Metrics", category: "analytics", domains: &["api.branch.io"], needed: true },
];

/// Domains that also serve the vendor's own sign-in, dashboard or website, or links people click
/// (googleadservices.com: sponsored search results). Reported and blockable for one app, never on the list.
const OFF_LIST: &[(u32, &[&str])] = &[
    (312, &["googleadservices.com"]),
    (12, &["appsflyer.com"]),
    (52, &["adjust.com"]),
    (72, &["applovin.com"]),
    (17, &["appboy.com"]),
    (32, &["tealiumiq.com", "tiqcdn.com"]),
    (300, &["heapanalytics.com"]),
    (56, &["comscore.com"]),
    (170, &["criteo.com"]),
    (173, &["taboola.com"]),
    (11, &["outbrain.com"]),
    (230, &["teads.tv"]),
    (53, &["chartboost.com"]),
    (57, &["cuebiq.com"]),
    (119, &["umeng.com"]),
    (153, &["bluekai.com"]),
    (145, &["rubiconproject.com"]),
    (236, &["pubmatic.com"]),
    (169, &["vungle.com"]),
    (199, &["tapjoy.com"]),
    (90, &["adcolony.com"]),
    (104, &["fyber.com"]),
    (106, &["inmobi.com"]),
    (162, &["appodeal.com"]),
];

#[derive(Serialize)]
struct Entry {
    name: String,
    category: String,
    #[serde(rename = "exodusID")]
    exodus_id: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    domains: Vec<String>,
    #[serde(rename = "offListDomains", skip_serializing_if = "Vec::is_empty")]
    off_list_domains: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    needed: bool,
}

#[derive(Serialize)]
struct Company {
    name: String,
    trackers: Vec<Entry>,
}

#[derive(Serialize)]
struct Output {
    version: u32,
    source: &'static str,
    license: &'static str,
    companies: Vec<Company>,
}

fn fail(message: String) -> ! {
    eprintln!("{message}");
    exit(1)
}

/// `[a-z0-9-]+(\.[a-z0-9-]+)+`
fn is_host(h: &str) -> bool {
    let labels: Vec<&str> = h.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty() && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn signature_hosts(sig: &str) -> Vec<String> {
    sig.split('|')
        .map(|alt| {
            alt.replace('\\', "")
                .trim_start_matches(|c| c == '.' || c == '*')
                .trim_start_matches('.')
                .trim()
                .to_lowercase()
        })
        .filter(|h| is_host(h))
        .collect()
}

fn sorted(items: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = items.iter().map(|s| s.to_string()).collect();
    v.sort();
    v
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [src, dst] = args.as_slice() else {
        fail("usage: build-trackers exodus.json trackers.json".into());
    };
    let raw = std::fs::read_to_string(src).unwrap_or_else(|e| fail(format!("{src}: {e}")));
    let exodus: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|e| fail(format!("{src}: {e}")));
    let off_list: HashMap<u32, &[&str]> = OFF_LIST.iter().copied().collect();

    let mut companies: HashMap<&str, Vec<Entry>> = HashMap::new();
    for p in PICKS {
        let t = &exodus["trackers"][p.id.to_string()];
        let (Some(tname), Some(sig)) = (t["name"].as_str(), t["network_signature"].as_str()) else {
            fail(format!("Exodus has no tracker {}", p.id));
        };
        let hosts = signature_hosts(sig);
        let off = off_list.get(&p.id).copied().unwrap_or(&[]);
        for d in p.domains.iter().chain(off) {
            let suffix = format!(".{d}");
            if !hosts.iter().any(|h| h == d || h.ends_with(&suffix)) {
                fail(format!("{d} is not from Exodus tracker {} ({tname}): {hosts:?}", p.id));
            }
        }
        if p.domains.is_empty() && off.is_empty() {
            fail(format!("tracker {} ({}) has no domains", p.id, p.name));
        }
        companies.entry(p.company).or_default().push(Entry {
            name: p.name.into(),
            category: p.category.into(),
            exodus_id: p.id,
            domains: sorted(p.domains),
            off_list_domains: sorted(off),
            needed: p.needed,
        });
    }
    let picked: BTreeSet<u32> = PICKS.iter().map(|p| p.id).collect();
    let unused: Vec<u32> = off_list.keys().copied().filter(|k| !picked.contains(k)).collect();
    if !unused.is_empty() {
        fail(format!("OFF_LIST names trackers that are not picked: {unused:?}"));
    }

    let (n_companies, listed, reported) = (
        companies.len(),
        companies.values().flatten().map(|t| t.domains.len()).sum::<usize>(),
        companies.values().flatten().map(|t| t.off_list_domains.len()).sum::<usize>(),
    );
    let mut companies: Vec<(&str, Vec<Entry>)> = companies.into_iter().collect();
    companies.sort_by_key(|(name, _)| name.to_lowercase());
    let output = Output {
        version: 1,
        source: "Exodus Privacy tracker database, https://reports.exodus-privacy.eu.org/en/trackers/",
        license: "Open Database License 1.0, see trackers-LICENSE.txt",
        companies: companies
            .into_iter()
            .map(|(name, mut trackers)| {
                trackers.sort_by_key(|t| t.name.to_lowercase());
                Company { name: name.into(), trackers }
            })
            .collect(),
    };
    let mut text = serde_json::to_string_pretty(&output).unwrap_or_else(|e| fail(e.to_string()));
    text.push('\n');
    std::fs::write(dst, text).unwrap_or_else(|e| fail(format!("{dst}: {e}")));
    println!("{} trackers, {n_companies} companies, {listed} listed domains, {reported} reported only", PICKS.len());
}
