// SPDX-License-Identifier: MPL-2.0
"use strict";

var { ExtensionCommon } = ChromeUtils.importESModule(
  "resource://gre/modules/ExtensionCommon.sys.mjs"
);
var { CustomizableUI } = ChromeUtils.importESModule(
  "moz-src:///browser/components/customizableui/CustomizableUI.sys.mjs"
);
var { AddonManager } = ChromeUtils.importESModule(
  "resource://gre/modules/AddonManager.sys.mjs"
);
var { ExtensionAPI, EventManager } = ExtensionCommon;

const THEME_PREF = "zerion.theme.config";
const THEME_BG_FILE = "zerion-theme-bg.txt";
const DEFAULTS_APPLIED_PREF = "zerion.defaults.v41.applied";
const MAX_THEME_BG_LEN = 3_500_000;

const BUILTIN_THEME_PRESETS = {
  "zerion-obsidian@zerion.local": {
    preset: "zerion-dark",
    mode: "dark",
    backdrop: "waves",
    bg1: "#2a3342",
    bg2: "#0d131d",
    bg3: "#05070b",
    accent: "#f1f5f9",
    blur: 10,
    tint: 14,
    shine: 88,
    refraction: 55,
    radius: 22,
    dim: 16,
    chromeCustom: false,
    chromeFrame: "#090d14",
    chromeToolbar: "#111622",
    chromeTab: "#1b2333",
    chromeText: "#f4f6fa"
  },
  "zerion-light@zerion.local": {
    preset: "zerion-light",
    mode: "light",
    backdrop: "waves",
    bg1: "#ffffff",
    bg2: "#cbd6e6",
    bg3: "#e8eef7",
    accent: "#0f172a",
    blur: 12,
    tint: 42,
    shine: 96,
    refraction: 45,
    radius: 22,
    dim: 0,
    chromeCustom: false,
    chromeFrame: "#dde4ef",
    chromeToolbar: "#eef2f9",
    chromeTab: "#ffffff",
    chromeText: "#0f172a"
  }
};

const PINNED_EXTENSION_IDS = [
  "zerion-vault@zerion.local",
  "uBlock0@raymondhill.net"
];

const pendingBridgeRequests = new Map();
const protectedTabs = new WeakSet();
let settingThemeInternally = false;

function ensureStandardDefaults() {
  const already = Services.prefs.getBoolPref(DEFAULTS_APPLIED_PREF, false);
  if (!already) {
    safeSetBool("sidebar.revamp", false);
    safeSetBool("sidebar.verticalTabs", false);
    safeSetString("sidebar.visibility", "hide-sidebar");
    safeSetBool("sidebar.new-sidebar.has-used", false);
    safeSetBool("browser.toolbarbuttons.introduced.sidebar-button", true);
    safeSetBool("browser.newtabpage.enabled", true);
    safeSetString("browser.startup.homepage", "about:newtab");
    safeSetBool(DEFAULTS_APPLIED_PREF, true);
  }
  try {
    CustomizableUI.removeWidgetFromArea("sidebar-button");
  } catch (_) {}
  for (const w of getBrowserWindows()) {
    try {
      if (w.SidebarController && w.SidebarController.isOpen) {
        w.SidebarController.hide();
      }
      const sm = w.document.getElementById("sidebar-main");
      if (sm) {
        sm.hidden = true;
      }
    } catch (_) {}
  }
}

function ensureExtensionsPinned() {
  ensureStandardDefaults();
  const results = {};
  for (const extId of PINNED_EXTENSION_IDS) {
    const widgetId = ExtensionCommon.makeWidgetId(extId) + "-browser-action";
    try {
      const placement = CustomizableUI.getPlacementOfWidget(widgetId);
      if (!placement || placement.area !== CustomizableUI.AREA_NAVBAR) {
        CustomizableUI.addWidgetToArea(widgetId, CustomizableUI.AREA_NAVBAR);
      }
      const after = CustomizableUI.getPlacementOfWidget(widgetId);
      results[widgetId] = after ? after.area : "missing";
    } catch (e) {
      results[widgetId] = "error:" + (e && e.message ? e.message : String(e));
    }
  }
  return results;
}

function safeSetBool(name, val) {
  try {
    if (Services.prefs.prefIsLocked(name)) {
      Services.prefs.unlockPref(name);
    }
    Services.prefs.setBoolPref(name, Boolean(val));
  } catch (_) {}
}

function safeSetInt(name, val) {
  try {
    if (Services.prefs.prefIsLocked(name)) {
      Services.prefs.unlockPref(name);
    }
    const n = Number(val);
    Services.prefs.setIntPref(name, Number.isFinite(n) ? Math.trunc(n) : 0);
  } catch (_) {}
}

function safeSetString(name, val) {
  try {
    if (Services.prefs.prefIsLocked(name)) {
      Services.prefs.unlockPref(name);
    }
    Services.prefs.setStringPref(name, val == null ? "" : String(val));
  } catch (_) {}
}

function readEnginePosture() {
  return {
    trrMode: Services.prefs.getIntPref("network.trr.mode", 0),
    trrUri: Services.prefs.getStringPref("network.trr.uri", ""),
    trrBootstrap: Services.prefs.getStringPref("network.trr.bootstrapAddr", ""),
    ipv6Disabled: Services.prefs.getBoolPref("network.dns.disableIPv6", false),
    webrtcDisabled: !Services.prefs.getBoolPref("media.peerconnection.enabled", true),
    proxyType: Services.prefs.getIntPref("network.proxy.type", 0),
    proxySocks: Services.prefs.getStringPref("network.proxy.socks", ""),
    proxySocksPort: Services.prefs.getIntPref("network.proxy.socks_port", 0),
    proxyRemoteDns: Services.prefs.getBoolPref("network.proxy.socks_remote_dns", false),
    proxyFailoverDirect: Services.prefs.getBoolPref("network.proxy.failover_direct", true),
    rfpEnabled: Services.prefs.getBoolPref("privacy.resistFingerprinting", false),
    letterboxingEnabled: Services.prefs.getBoolPref("privacy.resistFingerprinting.letterboxing", false),
    httpsOnly: Services.prefs.getBoolPref("dom.security.https_only_mode", false),
    telemetryDisabled: !Services.prefs.getBoolPref("datareporting.policy.dataSubmissionEnabled", true),
    signaturesRequired: Services.prefs.getBoolPref("xpinstall.signatures.required", true),
    appLocale: Services.locale.appLocaleAsBCP47
  };
}

function getBrowserWindows() {
  const wins = [];
  const recent = Services.wm.getMostRecentWindow("navigator:browser");
  if (recent && recent.gBrowser) {
    wins.push(recent);
  }
  const en = Services.wm.getEnumerator("navigator:browser");
  while (en.hasMoreElements()) {
    const w = en.getNext();
    if (w && w.gBrowser && w !== recent) {
      wins.push(w);
    }
  }
  return wins;
}

function getBrowserWindow() {
  return getBrowserWindows()[0] || Services.wm.getMostRecentWindow("navigator:browser");
}

function themeBgPath() {
  return PathUtils.join(PathUtils.profileDir, THEME_BG_FILE);
}

async function readThemeBg() {
  try {
    const p = themeBgPath();
    if (await IOUtils.exists(p)) {
      const txt = await IOUtils.readUTF8(p);
      if (txt && txt.startsWith("data:image/")) {
        return txt;
      }
    }
  } catch (_) {}
  return "";
}

async function writeThemeBg(dataUrl) {
  const p = themeBgPath();
  const s = String(dataUrl || "");
  if (!s) {
    try {
      if (await IOUtils.exists(p)) {
        await IOUtils.remove(p);
      }
    } catch (_) {}
    return "";
  }
  if (!s.startsWith("data:image/") || s.length > MAX_THEME_BG_LEN) {
    throw new Error("Invalid background image");
  }
  await IOUtils.writeUTF8(p, s);
  return s;
}

function readThemeConfigRaw() {
  try {
    const raw = Services.prefs.getStringPref(THEME_PREF, "");
    if (raw) {
      return JSON.parse(raw);
    }
  } catch (_) {}
  return null;
}

this.zerionNetwork = class extends ExtensionAPI {
  getAPI(context) {
    return {
      zerionNetwork: {
        async applyPolicy(config) {
          const cfg = config || {};
          safeSetBool("media.peerconnection.enabled", false);
          safeSetBool("media.peerconnection.ice.default_address_only", true);
          safeSetBool("media.peerconnection.ice.no_host", true);
          safeSetBool("media.peerconnection.ice.proxy_only_if_behind_proxy", true);
          safeSetBool("network.proxy.socks_remote_dns", true);
          safeSetBool("network.proxy.failover_direct", false);
          safeSetBool("network.dns.disablePrefetch", true);
          safeSetBool("network.dns.disableIPv6", Boolean(cfg.disableIpv6));

          if (cfg.dnsMode === "quad9_doh") {
            safeSetInt("network.trr.mode", 3);
            safeSetString("network.trr.uri", "https://dns.quad9.net/dns-query");
            safeSetString("network.trr.custom_uri", "https://dns.quad9.net/dns-query");
            safeSetString("network.trr.bootstrapAddr", "9.9.9.9");
            safeSetBool("network.trr.strict_native_fallback", false);
            safeSetBool("network.trr.allow-rfc1918", false);
          } else if (cfg.dnsMode === "vpn_tunnel") {
            safeSetInt("network.trr.mode", 5);
            safeSetString("network.trr.uri", "https://dns.quad9.net/dns-query");
            safeSetString("network.trr.custom_uri", "https://dns.quad9.net/dns-query");
            safeSetString("network.trr.bootstrapAddr", "9.9.9.9");
            safeSetBool("network.trr.strict_native_fallback", false);
          } else {
            safeSetInt("network.trr.mode", 3);
            safeSetString("network.trr.uri", "https://127.0.0.1:1/fail-closed");
            safeSetString("network.trr.custom_uri", "https://127.0.0.1:1/fail-closed");
            safeSetString("network.trr.bootstrapAddr", "127.0.0.1");
            safeSetBool("network.trr.strict_native_fallback", false);
          }

          const proxyHost = String(cfg.proxyHost || "").trim();
          const portNum = Math.trunc(Number(cfg.proxyPort || 0));
          const validPort = Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535;
          if (cfg.proxyType === "lockout") {
            safeSetInt("network.proxy.type", 1);
            safeSetString("network.proxy.http", "127.0.0.1");
            safeSetInt("network.proxy.http_port", 1);
            safeSetString("network.proxy.ssl", "127.0.0.1");
            safeSetInt("network.proxy.ssl_port", 1);
            safeSetString("network.proxy.socks", "127.0.0.1");
            safeSetInt("network.proxy.socks_port", 1);
            safeSetInt("network.proxy.socks_version", 5);
            safeSetString("network.proxy.no_proxies_on", "");
          } else if (cfg.proxyType === "socks5" && proxyHost && validPort) {
            safeSetInt("network.proxy.type", 1);
            safeSetString("network.proxy.http", "");
            safeSetInt("network.proxy.http_port", 0);
            safeSetString("network.proxy.ssl", "");
            safeSetInt("network.proxy.ssl_port", 0);
            safeSetString("network.proxy.socks", proxyHost);
            safeSetInt("network.proxy.socks_port", portNum);
            safeSetInt("network.proxy.socks_version", 5);
            safeSetString("network.proxy.no_proxies_on", "");
          } else if (cfg.proxyType === "http" && proxyHost && validPort) {
            safeSetInt("network.proxy.type", 1);
            safeSetString("network.proxy.http", proxyHost);
            safeSetInt("network.proxy.http_port", portNum);
            safeSetString("network.proxy.ssl", proxyHost);
            safeSetInt("network.proxy.ssl_port", portNum);
            safeSetString("network.proxy.socks", "");
            safeSetInt("network.proxy.socks_port", 0);
            safeSetString("network.proxy.no_proxies_on", "");
          } else {
            safeSetInt("network.proxy.type", 0);
            safeSetString("network.proxy.http", "");
            safeSetInt("network.proxy.http_port", 0);
            safeSetString("network.proxy.ssl", "");
            safeSetInt("network.proxy.ssl_port", 0);
            safeSetString("network.proxy.socks", "");
            safeSetInt("network.proxy.socks_port", 0);
          }

          return readEnginePosture();
        },

        async getEnginePosture() {
          return readEnginePosture();
        },

        async ensureToolbarPinned() {
          return ensureExtensionsPinned();
        },

        async openNewTab(tabId) {
          const principal = Services.scriptSecurityManager.getSystemPrincipal();
          const targetUrl = context.extension.baseURI.resolve("newtab.html");
          let nativeTab = null;
          let targetWin = null;
          try {
            if (typeof tabId === "number" && context.extension.tabManager) {
              const extTab = context.extension.tabManager.get(tabId, null);
              if (extTab && extTab.nativeTab) {
                nativeTab = extTab.nativeTab;
                targetWin = nativeTab.ownerGlobal;
              }
            }
          } catch (_) {}
          if (!nativeTab) {
            targetWin = getBrowserWindow();
            if (targetWin && targetWin.gBrowser) {
              nativeTab = targetWin.gBrowser.selectedTab;
            }
          }
          if (!nativeTab || !nativeTab.linkedBrowser) {
            return false;
          }
          const br = nativeTab.linkedBrowser;
          const curSpec = br.currentURI ? br.currentURI.spec : "";
          const pendingSpec = br.pendingURI ? br.pendingURI.spec : "";
          const allowedFrom = new Set([
            "",
            "about:blank",
            "about:newtab",
            "about:home",
            "about:privatebrowsing",
            "about:mullvad-browser"
          ]);
          if (protectedTabs.has(nativeTab)) {
            return false;
          }
          if (pendingSpec && !allowedFrom.has(pendingSpec)) {
            return false;
          }
          if (curSpec === targetUrl) {
            if (targetWin && targetWin.gBrowser && targetWin.gBrowser.selectedTab === nativeTab && targetWin.gURLBar) {
              targetWin.gURLBar.value = "";
            }
            return true;
          }
          if (!allowedFrom.has(curSpec)) {
            return false;
          }
          try {
            br.initialPageLoadedFromUserAction = targetUrl;
            br.loadURI(Services.io.newURI(targetUrl), {
              triggeringPrincipal: principal
            });
            if (targetWin && targetWin.gBrowser && targetWin.gBrowser.selectedTab === nativeTab && targetWin.gURLBar) {
              targetWin.gURLBar.value = "";
            }
            return true;
          } catch (_) {
            return false;
          }
        },

        async openSettings(section) {
          const clean = String(section || "").replace(/^#/, "").replace(/[^a-zA-Z0-9_-]/g, "");
          const suffix = clean ? "#" + clean : "";
          const url = "about:preferences" + suffix;
          const principal = Services.scriptSecurityManager.getSystemPrincipal();
          const wins = getBrowserWindows();
          for (const w of wins) {
            try {
              const existing = Array.from(w.gBrowser.tabs || []).find((tab) => {
                const spec = tab.linkedBrowser && tab.linkedBrowser.currentURI ? tab.linkedBrowser.currentURI.spec : "";
                return spec.startsWith("about:preferences");
              });
              if (existing) {
                w.gBrowser.selectedTab = existing;
                const br = existing.linkedBrowser;
                const cw = br && br.contentWindow;
                if (clean && cw && cw.location) {
                  if (cw.location.hash === "#" + clean) {
                    cw.dispatchEvent(new cw.HashChangeEvent("hashchange"));
                  } else {
                    cw.location.hash = "#" + clean;
                  }
                } else if (br && typeof br.loadURI === "function") {
                  br.loadURI(Services.io.newURI(url), { triggeringPrincipal: principal });
                }
                if (typeof w.focus === "function") {
                  w.focus();
                }
                return true;
              }
            } catch (_) {}
          }
          const win = wins[0] || null;
          if (!win) {
            try {
              Services.ww.openWindow(
                null,
                "chrome://browser/content/browser.xhtml",
                "_blank",
                "chrome,all,dialog=no",
                Services.io.newURI(url)
              );
              return true;
            } catch (_) {
              return false;
            }
          }
          try {
            if (win.gBrowser && typeof win.gBrowser.addTrustedTab === "function") {
              const created = win.gBrowser.addTrustedTab(url, { triggeringPrincipal: principal, inBackground: false });
              if (created) {
                protectedTabs.add(created);
                win.gBrowser.selectedTab = created;
              }
              if (typeof win.focus === "function") {
                win.focus();
              }
              return true;
            }
          } catch (_) {}
          try {
            if (win.gBrowser && typeof win.gBrowser.addTab === "function") {
              win.gBrowser.selectedTab = win.gBrowser.addTab(url, {
                triggeringPrincipal: principal,
                inBackground: false
              });
              if (typeof win.focus === "function") {
                win.focus();
              }
              return true;
            }
          } catch (_) {}
          try {
            if (typeof win.openTrustedLinkIn === "function") {
              win.openTrustedLinkIn(url, "tab", { triggeringPrincipal: principal });
              if (typeof win.focus === "function") {
                win.focus();
              }
              return true;
            }
          } catch (_) {}
          try {
            if (typeof win.openPreferences === "function") {
              win.openPreferences(clean || undefined);
              if (typeof win.focus === "function") {
                win.focus();
              }
              return true;
            }
          } catch (_) {}
          return false;
        },

        async getDefaultBrowserState() {
          const dismissed = Services.prefs.getBoolPref("zerion.defaultBrowserPrompt.dismissed", false);
          let isDefault = false;
          let canCheck = false;
          try {
            const { ShellService } = ChromeUtils.importESModule(
              "moz-src:///browser/components/shell/ShellService.sys.mjs"
            );
            if (ShellService && typeof ShellService.isDefaultBrowser === "function") {
              canCheck = true;
              isDefault = Boolean(ShellService.isDefaultBrowser(false, true));
            }
          } catch (_) {}
          return { isDefault, dismissed, canCheck };
        },

        async setDefaultBrowser() {
          try {
            const { ShellService } = ChromeUtils.importESModule(
              "moz-src:///browser/components/shell/ShellService.sys.mjs"
            );
            if (ShellService && typeof ShellService.setDefaultBrowser === "function") {
              await ShellService.setDefaultBrowser(false);
              return true;
            }
          } catch (_) {}
          try {
            const proto = Cc["@mozilla.org/uriloader/external-protocol-service;1"]
              .getService(Ci.nsIExternalProtocolService);
            proto.loadURI(Services.io.newURI("ms-settings:defaultapps?registeredAppUser=Zerion"));
            return true;
          } catch (_) {
            return false;
          }
        },

        async dismissDefaultBrowserPrompt() {
          safeSetBool("zerion.defaultBrowserPrompt.dismissed", true);
          return true;
        },

        async getAutoUpdatePrefs() {
          return {
            autoCheck: Services.prefs.getBoolPref("zerion.updates.autoCheck", true),
            autoDownload: Services.prefs.getBoolPref("zerion.updates.autoDownload", true)
          };
        },

        async setAutoUpdatePrefs(prefs) {
          if (prefs && typeof prefs.autoCheck === "boolean") {
            safeSetBool("zerion.updates.autoCheck", prefs.autoCheck);
          }
          if (prefs && typeof prefs.autoDownload === "boolean") {
            safeSetBool("zerion.updates.autoDownload", prefs.autoDownload);
          }
          return {
            autoCheck: Services.prefs.getBoolPref("zerion.updates.autoCheck", true),
            autoDownload: Services.prefs.getBoolPref("zerion.updates.autoDownload", true)
          };
        },

        async getThemeConfig() {
          const config = readThemeConfigRaw();
          const bgData = await readThemeBg();
          return { config, bgData };
        },

        async setThemeConfig(config) {
          if (!config || typeof config !== "object") {
            return { ok: false };
          }
          settingThemeInternally = true;
          try {
            safeSetString(THEME_PREF, JSON.stringify(config));
            if (config.preset === "zerion-light" || (config.mode === "light" && config.preset !== "zerion-dark")) {
              safeSetInt("ui.systemUsesDarkTheme", 0);
              safeSetInt("layout.css.prefers-color-scheme.content-override", 1);
              try {
                const tAddon = await AddonManager.getAddonByID("zerion-light@zerion.local");
                if (tAddon && !tAddon.isActive && config.preset === "zerion-light") {
                  await tAddon.enable();
                }
              } catch (_) {}
            } else {
              safeSetInt("ui.systemUsesDarkTheme", 1);
              safeSetInt("layout.css.prefers-color-scheme.content-override", 0);
              try {
                const tAddon = await AddonManager.getAddonByID("zerion-obsidian@zerion.local");
                if (tAddon && !tAddon.isActive && config.preset === "zerion-dark") {
                  await tAddon.enable();
                }
              } catch (_) {}
            }
          } finally {
            settingThemeInternally = false;
          }
          const payload = { config };
          Services.obs.notifyObservers({ wrappedJSObject: payload }, "zerion-theme-changed");
          return { ok: true, config };
        },

        async saveThemeBg(dataUrl) {
          const saved = await writeThemeBg(dataUrl);
          Services.obs.notifyObservers({ wrappedJSObject: { bgUpdated: true } }, "zerion-theme-changed");
          return { ok: true, hasBg: Boolean(saved) };
        },

        async getThemeBg() {
          return await readThemeBg();
        },

        async replyBridge(requestId, response) {
          const entry = pendingBridgeRequests.get(requestId);
          if (!entry) {
            return false;
          }
          pendingBridgeRequests.delete(requestId);
          try {
            entry.resolve(response);
          } catch (_) {}
          return true;
        },

        onBridgeRequest: new EventManager({
          context,
          name: "zerionNetwork.onBridgeRequest",
          register: (fire) => {
            const observer = {
              observe(subject) {
                const req = subject && subject.wrappedJSObject;
                if (!req || !req.id || typeof req.resolve !== "function") {
                  return;
                }
                pendingBridgeRequests.set(req.id, { resolve: req.resolve });
                req.handled = true;
                try {
                  fire.async({
                    id: req.id,
                    type: req.type,
                    cmd: req.cmd || "",
                    section: req.section || "",
                    payload: req.payload || {}
                  });
                } catch (_) {
                  pendingBridgeRequests.delete(req.id);
                  req.handled = false;
                }
              }
            };
            Services.obs.addObserver(observer, "zerion-bridge-request");
            return () => {
              Services.obs.removeObserver(observer, "zerion-bridge-request");
              for (const [, entry] of pendingBridgeRequests.entries()) {
                try {
                  entry.resolve({ ok: false, error: "BRIDGE_NOT_READY" });
                } catch (_) {}
              }
              pendingBridgeRequests.clear();
            };
          }
        }).api(),

        onThemeChanged: new EventManager({
          context,
          name: "zerionNetwork.onThemeChanged",
          register: (fire) => {
            const observer = {
              observe(subject) {
                const payload = (subject && subject.wrappedJSObject) || {};
                fire.async(payload);
              }
            };
            const themePrefObserver = {
              observe() {
                if (settingThemeInternally) {
                  return;
                }
                const activeId = Services.prefs.getStringPref("extensions.activeThemeID", "");
                const preset = BUILTIN_THEME_PRESETS[activeId];
                if (!preset) {
                  return;
                }
                const cur = readThemeConfigRaw();
                if (cur && cur.preset === preset.preset) {
                  return;
                }
                safeSetString(THEME_PREF, JSON.stringify(preset));
                safeSetInt("ui.systemUsesDarkTheme", preset.mode === "light" ? 0 : 1);
                safeSetInt("layout.css.prefers-color-scheme.content-override", preset.mode === "light" ? 1 : 0);
                fire.async({ config: preset });
              }
            };
            Services.obs.addObserver(observer, "zerion-theme-changed");
            Services.prefs.addObserver("extensions.activeThemeID", themePrefObserver);
            return () => {
              Services.obs.removeObserver(observer, "zerion-theme-changed");
              try {
                Services.prefs.removeObserver("extensions.activeThemeID", themePrefObserver);
              } catch (_) {}
            };
          }
        }).api()
      }
    };
  }
};
