use crate::extensions::schema::{ExtensionScriptRule, InstalledExtension};

pub const UBLOCK_ID: &str = "ublock-origin-builtin";

const UBLOCK_COSMETIC_CSS: &str = r#"
ytd-ad-slot-renderer,
ytd-banner-promo-renderer,
ytd-promoted-sparkles-web-renderer,
ytd-display-ad-renderer,
ytd-companion-slot-renderer,
ytd-action-companion-ad-renderer,
ytd-in-feed-ad-layout-renderer,
ytd-statement-banner-renderer,
#player-ads,
#masthead-ad,
.ytp-ad-module,
.ytp-ad-overlay-container,
.ytp-ad-text-overlay,
.video-ads,
ins.adsbygoogle,
[id^="google_ads_iframe"],
[id^="div-gpt-ad"],
iframe[src*="doubleclick.net"],
iframe[src*="googlesyndication.com"],
.taboola-widget,
.outbrain-widget {
  display: none !important;
  visibility: hidden !important;
  height: 0 !important;
  pointer-events: none !important;
}
"#;

const UBLOCK_RUNTIME_JS: &str = r#"
(function(){
  'use strict';
  if (window !== window.top) return;
  if (!/(^|\.)youtube\.com$/i.test(location.hostname)) return;
  let boundPlayer = null;
  let playerObs = null;
  const runSkip = function() {
    try {
      const player = boundPlayer && boundPlayer.isConnected ? boundPlayer : document.querySelector('.html5-video-player');
      if (player && player.classList.contains('ad-showing')) {
        const video = player.querySelector('video');
        if (video && isFinite(video.duration) && video.duration > 0) {
          video.muted = true;
          video.currentTime = video.duration;
        }
        const skipBtn = player.querySelector('.ytp-skip-ad-button, .ytp-ad-skip-button, .ytp-ad-skip-button-modern');
        if (skipBtn) skipBtn.click();
      }
    } catch (_) {}
  };
  const attachPlayer = function() {
    const player = document.querySelector('.html5-video-player');
    if (!player) return;
    if (player !== boundPlayer) {
      if (playerObs) playerObs.disconnect();
      boundPlayer = player;
      playerObs = new MutationObserver(runSkip);
      playerObs.observe(player, { attributes: true, attributeFilter: ['class'] });
    }
    runSkip();
  };
  window.addEventListener('yt-navigate-finish', attachPlayer, true);
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', attachPlayer, { once: true });
  } else {
    attachPlayer();
  }
  setInterval(function() {
    if (document.hidden) return;
    if (!boundPlayer || !boundPlayer.isConnected) {
      attachPlayer();
    } else if (boundPlayer.classList.contains('ad-showing')) {
      runSkip();
    }
  }, 900);
})();
"#;

const EXT_MATCH_HELPER_JS: &str = r#"
const href = location.href;
if (!href || href === 'about:blank') return;
const ok = patterns.some(function(p) {
  if (p === '<all_urls>' || p === '*://*/*') return true;
  const esc = p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  try { return new RegExp('^' + esc + '$').test(href); } catch (_) { return false; }
});
if (!ok) return;
if (css) {
  const injectCss = function() {
    try {
      const root = document.head || document.documentElement;
      if (!root) return;
      const s = document.createElement('style');
      s.textContent = css;
      root.appendChild(s);
    } catch (_) {}
  };
  if (document.documentElement) injectCss();
  else document.addEventListener('DOMContentLoaded', injectCss, { once: true });
}
"#;

pub fn builtin_ublock_extension() -> InstalledExtension {
    InstalledExtension {
        id: UBLOCK_ID.to_string(),
        name: "uBlock Origin".to_string(),
        version: "1.61.2".to_string(),
        description: "Network ad & tracker filter, YouTube ad skipper, and cosmetic element shield.".to_string(),
        source: "Built-in".to_string(),
        enabled: true,
        rules: vec![ExtensionScriptRule {
            matches: vec!["<all_urls>".to_string()],
            js_code: UBLOCK_RUNTIME_JS.to_string(),
            css_code: UBLOCK_COSMETIC_CSS.to_string(),
        }],
    }
}

pub fn build_extensions_preload(extensions: &[InstalledExtension]) -> String {
    let mut out = String::new();
    for ext in extensions {
        if !ext.enabled {
            continue;
        }
        for rule in &ext.rules {
            let matches_json = serde_json::to_string(&rule.matches).unwrap_or_else(|_| "[]".to_string());
            let css_json = serde_json::to_string(&rule.css_code).unwrap_or_else(|_| "\"\"".to_string());
            out.push_str("(function(){const patterns=");
            out.push_str(&matches_json);
            out.push_str(";const css=");
            out.push_str(&css_json);
            out.push_str(";");
            out.push_str(EXT_MATCH_HELPER_JS);
            out.push_str(&rule.js_code);
            out.push_str("})();");
        }
    }
    out
}
