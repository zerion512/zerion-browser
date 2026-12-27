pub const CORE_BLOCKLIST: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "google-analytics.com",
    "googletagmanager.com",
    "googletagservices.com",
    "pagead2.googlesyndication.com",
    "adservice.google.com",
    "tpc.googlesyndication.com",
    "ade.googlesyndication.com",
    "partner.googleadservices.com",
    "www.google-analytics.com",
    "ssl.google-analytics.com",
    "analytics.google.com",
    "ad.doubleclick.net",
    "cm.g.doubleclick.net",
    "stats.g.doubleclick.net",
    "pixel.facebook.com",
    "an.facebook.com",
    "ads.twitter.com",
    "analytics.twitter.com",
    "static.ads-twitter.com",
    "analytics.tiktok.com",
    "business-api.tiktok.com",
    "ads.tiktok.com",
    "log-va.tiktokv.com",
    "mon-va.tiktokv.com",
    "hotjar.com",
    "static.hotjar.com",
    "vars.hotjar.com",
    "script.hotjar.com",
    "mixpanel.com",
    "api.mixpanel.com",
    "api-js.mixpanel.com",
    "cdn.mxpnl.com",
    "segment.io",
    "api.segment.io",
    "cdn.segment.com",
    "amplitude.com",
    "api.amplitude.com",
    "api2.amplitude.com",
    "cdn.amplitude.com",
    "clarity.ms",
    "c.clarity.ms",
    "scorecardresearch.com",
    "sb.scorecardresearch.com",
    "quantserve.com",
    "pixel.quantserve.com",
    "criteo.com",
    "criteo.net",
    "gum.criteo.com",
    "bidder.criteo.com",
    "taboola.com",
    "cdn.taboola.com",
    "trc.taboola.com",
    "outbrain.com",
    "widgets.outbrain.com",
    "log.outbrain.com",
    "fullstory.com",
    "rs.fullstory.com",
    "edge.fullstory.com",
    "mouseflow.com",
    "cdn.mouseflow.com",
    "crazyegg.com",
    "script.crazyegg.com",
    "adnxs.com",
    "ib.adnxs.com",
    "secure.adnxs.com",
    "rubiconproject.com",
    "fastlane.rubiconproject.com",
    "pixel.rubiconproject.com",
    "pubmatic.com",
    "ads.pubmatic.com",
    "hbopenbid.pubmatic.com",
    "openx.net",
    "rtb.openx.net",
    "casalemedia.com",
    "as-sec.casalemedia.com",
    "amazon-adsystem.com",
    "aax.amazon-adsystem.com",
    "c.amazon-adsystem.com",
    "fls-na.amazon.com",
    "fls-eu.amazon.com",
    "ads.linkedin.com",
    "px.ads.linkedin.com",
    "snap.licdn.com",
    "bat.bing.com",
    "c.bing.com",
    "ads.yahoo.com",
    "analytics.yahoo.com",
    "geo.yahoo.com",
    "mc.yandex.ru",
    "metrika.yandex.ru",
    "an.yandex.ru",
    "adroll.com",
    "d.adroll.com",
    "s.adroll.com",
    "branch.io",
    "api2.branch.io",
    "appsflyer.com",
    "t.appsflyer.com",
    "adjust.com",
    "app.adjust.com",
    "kochava.com",
    "control.kochava.com",
    "coinhive.com",
    "coin-hive.com",
    "authedmine.com",
    "cryptoloot.pro",
    "crypto-loot.com",
    "minero.cc",
    "webminepool.com",
    "monerominer.rocks",
    "coinimp.com",
    "jsecoin.com",
    "ppoi.org",
    "telemetry.mozilla.org",
    "incoming.telemetry.mozilla.org",
    "events.data.microsoft.com",
    "vortex.data.microsoft.com",
    "browser.events.data.msn.com",
    "mobile.events.data.microsoft.com",
    "self.events.data.microsoft.com",
    "watson.telemetry.microsoft.com",
    "metrics.icloud.com",
    "xp.apple.com",
    "braze.com",
    "sdk.iad-01.braze.com",
    "heapanalytics.com",
    "cdn.heapanalytics.com",
    "logrocket.com",
    "r.lr-ingest.io",
    "cdn.lr-ingest.io",
    "smartlook.com",
    "rec.smartlook.com",
    "luckyorange.com",
    "cdn.luckyorange.com",
    "optimizely.com",
    "logx.optimizely.com",
    "demdex.net",
    "dpm.demdex.net",
    "omtrdc.net",
    "2o7.net",
    "bluekai.com",
    "tags.bluekai.com",
    "krxd.net",
    "beacon.krxd.net",
    "exelator.com",
    "loadm.exelator.com",
    "tapad.com",
    "pixel.tapad.com",
    "sharethis.com",
    "addthis.com",
    "chartbeat.com",
    "ping.chartbeat.net",
    "parsely.com",
    "pixel.parsely.com",
    "kissmetrics.com",
    "trk.kissmetrics.com",
    "pardot.com",
    "pi.pardot.com",
    "track.hubspot.com",
    "js.hs-analytics.net",
    "js.hs-banner.com",
    "js.hscollectedforms.net",
    "marketo.net",
    "munchkin.marketo.net",
    "adsrvr.org",
    "match.adsrvr.org",
    "insight.adsrvr.org",
    "mathtag.com",
    "pixel.mathtag.com",
    "rlcdn.com",
    "id5-sync.com",
    "liadm.com",
    "rp.liadm.com",
    "3lift.com",
    "tlx.3lift.com",
    "sharethrough.com",
    "btlr.sharethrough.com",
    "indexww.com",
    "htlb.casalemedia.com",
    "bidswitch.net",
    "x.bidswitch.net",
    "smartadserver.com",
    "yieldmo.com",
    "teads.tv",
    "a.teads.tv",
    "pendo.io",
    "cdn.pendo.io",
    "fpjs.io",
    "api.fpjs.io",
    "openfpcdn.io",
    "cdn.fpjs.io",
    "fpnpmcdn.net",
    "tr.snapchat.com",
    "sc-static.net",
    "ct.pinterest.com",
    "trk.pinterest.com",
    "alb.reddit.com",
    "events.redditmedia.com",
    "pixel-config.reddit.com",
    "stats.wp.com",
    "pixel.wp.com",
    "bam.nr-data.net",
    "js-agent.newrelic.com",
    "browser-intake-datadoghq.com",
    "browser-intake-datadoghq.eu",
    "sessions.bugsnag.com",
    "notify.bugsnag.com",
    "adform.net",
    "track.adform.net",
    "adcolony.com",
    "applovin.com",
    "unityads.unity3d.com",
    "vungle.com",
    "inmobi.com",
    "mopub.com",
    "mediavine.com",
    "scripts.mediavine.com",
    "adthrive.com",
    "ads.adthrive.com",
    "mgid.com",
    "servicer.mgid.com",
    "revcontent.com",
    "trends.revcontent.com",
    "propellerads.com",
    "popads.net",
    "popcash.net",
    "exoclick.com",
    "syndication.exoclick.com",
    "trafficjunky.net",
    "ads.trafficjunky.net",
    "doubleverify.com",
    "cdn.doubleverify.com",
    "moatads.com",
    "z.moatads.com",
    "adsafeprotected.com",
    "pixel.adsafeprotected.com",
    "quantcount.com",
    "comscore.com",
    "imrworldwide.com",
    "secure-us.imrworldwide.com",
    "agkn.com",
    "d.agkn.com",
    "liveramp.com",
    "sp.analytics.yahoo.com",
    "smetrics.cnn.com",
    "metrics.brightcove.com",
    "plausible.io",
    "static.cloudflareinsights.com",
    "cloudflareinsights.com",
    "mc.yandex.com",
    "top-fwz1.mail.ru",
    "doubleclick.com",
    "adsystem.com",
    "adition.com",
    "imagesrv.adition.com",
    "serving-sys.com",
    "bs.serving-sys.com",
    "flashtalking.com",
    "servedby.flashtalking.com",
    "zemanta.com",
    "b1sync.zemanta.com",
    "eyeota.net",
    "ps.eyeota.net",
    "crwdcntrl.net",
    "bcp.crwdcntrl.net",
    "intentiq.com",
    "api.intentiq.com",
    "uidapi.com",
    "prod.uidapi.com",
    "sharedid.org",
    "prebid.org",
    "adsco.re",
    "c.adsco.re",
    "histats.com",
    "s10.histats.com",
    "statcounter.com",
    "c.statcounter.com",
    "matomo.cloud",
    "piwik.pro",
    "posthog.com",
    "us.i.posthog.com",
    "eu.i.posthog.com",
    "app.posthog.com",
    "rudderstack.com",
    "cdn.rudderlabs.com",
    "snowplowanalytics.com",
    "dynatrace.com",
    "js-cdn.dynatrace.com",
    "go-mpulse.net",
    "c.go-mpulse.net",
    "quantummetric.com",
    "cdn.quantummetric.com",
    "contentsquare.net",
    "t.contentsquare.net",
    "c.contentsquare.net",
    "inspectlet.com",
    "cdn.inspectlet.com",
    "glassboxdigital.io",
    "decibelinsight.net",
    "cdn.decibelinsight.net",
    "vwo.com",
    "dev.visualwebsiteoptimizer.com",
    "abtasty.com",
    "try.abtasty.com",
    "kameleoon.eu",
    "kameleoon.io",
    "klaviyo.com",
    "static-tracking.klaviyo.com",
    "a.klaviyo.com",
    "omnisend.com",
    "wt.omnisendlink.com",
    "impactradius.com",
    "d.impactradius-event.com",
    "awin1.com",
    "dwin1.com",
    "cj.com",
    "emjcd.com",
    "skimresources.com",
    "s.skimresources.com",
    "viglink.com",
    "cdn.viglink.com",
    "fpjs.io",
    "fpcdn.io",
    "fingerprintjs.com",
    "datadoghq-browser-agent.com",
    "browser-intake-datadoghq.com",
    "sentry-cdn.com",
    "bugsnag.com",
    "newrelic.com",
    "bam.nr-data.net",
    "js-agent.newrelic.com",
    "onesignal.com",
    "cdn.onesignal.com",
    "intercom.io",
    "widget.intercom.io",
    "pendo.io",
    "cdn.pendo.io",
    "walkme.com",
    "qualtrics.com",
    "siteintercept.qualtrics.com",
    "permutive.com",
    "cdn.permutive.com",
    "liveramp.com",
    "idsync.rlcdn.com",
    "lotame.com",
    "tags.crwdcntrl.net",
    "doubleverify.com",
    "cdn.doubleverify.com",
    "moatads.com",
    "z.moatads.com",
    "pixel.adsafeprotected.com",
];

const TRACKING_PIXEL_PATH_TOKENS: &[&str] = &[
    "/pixel.gif",
    "/track.gif",
    "/beacon.gif",
    "/telemetry/collect",
    "/analytics/collect",
    "/g/collect",
    "/j/collect",
    "/r/collect",
    "/tr/?id=",
    "/pagead/conversion",
    "/__utm.gif",
    "/b/ss/",
    "/openx/pixel",
];

static CORE_BLOCKSET: std::sync::OnceLock<std::collections::HashSet<&'static str>> =
    std::sync::OnceLock::new();

static CUSTOM_BLOCKSET_CACHE: std::sync::OnceLock<
    std::sync::RwLock<(u64, std::sync::Arc<std::collections::HashSet<String>>)>,
> = std::sync::OnceLock::new();

fn core_blockset() -> &'static std::collections::HashSet<&'static str> {
    CORE_BLOCKSET.get_or_init(|| CORE_BLOCKLIST.iter().copied().collect())
}

pub fn invalidate_custom_blocklist_cache() {
    if let Some(lock) = CUSTOM_BLOCKSET_CACHE.get() {
        if let Ok(mut g) = lock.write() {
            g.0 = 0;
            g.1 = std::sync::Arc::new(std::collections::HashSet::new());
        }
    }
}

pub fn parse_filter_domain_rule(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if s.is_empty() || s.starts_with('!') || s.starts_with('#') || s.starts_with("@@") {
        return None;
    }
    if let Some(rest) = s
        .strip_prefix("0.0.0.0 ")
        .or_else(|| s.strip_prefix("127.0.0.1 "))
    {
        s = rest.trim();
    }
    if let Some(rest) = s.strip_prefix("||") {
        s = rest.split(['^', '/', '$']).next().unwrap_or("");
    }
    let clean = s
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 253 || !clean.contains('.') || clean.contains(' ') {
        return None;
    }
    if !clean
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    {
        return None;
    }
    Some(clean)
}

fn compiled_custom_blockset(
    custom_rules: &[String],
) -> std::sync::Arc<std::collections::HashSet<String>> {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    custom_rules.hash(&mut hasher);
    let sig = hasher.finish() | 1;
    let cache = CUSTOM_BLOCKSET_CACHE.get_or_init(|| {
        std::sync::RwLock::new((0, std::sync::Arc::new(std::collections::HashSet::new())))
    });
    if let Ok(g) = cache.read() {
        if g.0 == sig {
            return g.1.clone();
        }
    }
    let mut set = std::collections::HashSet::with_capacity(custom_rules.len());
    for raw in custom_rules {
        if let Some(dom) = parse_filter_domain_rule(raw) {
            set.insert(dom);
        }
    }
    let arc = std::sync::Arc::new(set);
    if let Ok(mut g) = cache.write() {
        g.0 = sig;
        g.1 = arc.clone();
    }
    arc
}

pub fn matches_domain(host: &str, rule: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let r = parse_filter_domain_rule(rule).unwrap_or_else(|| {
        rule.trim()
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase()
    });
    if r.is_empty() || h.len() < r.len() {
        return false;
    }
    if h == r {
        return true;
    }
    h.ends_with(&r) && h.as_bytes()[h.len() - r.len() - 1] == b'.'
}

pub fn is_tracking_pixel_path(path_and_query: &str) -> bool {
    let lower = path_and_query.to_ascii_lowercase();
    TRACKING_PIXEL_PATH_TOKENS
        .iter()
        .any(|tok| lower.contains(tok))
}

pub fn is_host_blocked(host: &str, custom_rules: &[String]) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    let core = core_blockset();
    let custom_opt = if custom_rules.is_empty() {
        None
    } else {
        Some(compiled_custom_blockset(custom_rules))
    };
    let mut slice = h.as_str();
    loop {
        if core.contains(slice) {
            return true;
        }
        if let Some(ref cset) = custom_opt {
            if cset.contains(slice) {
                return true;
            }
        }
        match slice.find('.') {
            Some(idx) => slice = &slice[idx + 1..],
            None => break,
        }
    }
    false
}

pub fn build_js_blocklist(custom_rules: &[String]) -> String {
    let mut combined: Vec<String> = CORE_BLOCKLIST.iter().map(|s| (*s).to_string()).collect();
    for rule in custom_rules {
        if let Some(clean) = parse_filter_domain_rule(rule) {
            combined.push(clean);
        }
    }
    serde_json::to_string(&combined).unwrap_or_else(|_| "[]".to_string())
}
