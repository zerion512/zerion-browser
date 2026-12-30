// SPDX-License-Identifier: MIT
"use strict";

const VAULT_HOST = "com.zerion.vault";
const UPDATER_HOST = "com.zerion.updater";
const POLICY_KEY = "zerion_network_policy_v4";
const NEVER_SAVE_KEY = "zerion_never_save_v4";
const PENDING_TTL_MS = 300000;

const DEFAULT_POLICY = {
  desiredMode: "quad9_doh",
  useVpnSocks5: false,
  disableIpv6: true,
  customProxyType: "none",
  customProxyHost: "",
  customProxyPort: 0
};

let vaultPort = null;
let vaultReqSeq = 0;
let updaterReqSeq = 0;
const vaultPending = new Map();

let currentPolicy = { ...DEFAULT_POLICY };
let lastVpnProbe = { state: "disconnected", tunnel_interface: "", tunnel_ip: "", dns_servers: [], reason: "" };
let lastPosture = null;
let effectiveMode = "quad9_doh";
let lockedOut = false;
let lockoutReason = "";
let pendingCredential = null;
let pendingExpireTimer = null;
let neverSaveDomains = [];

function normalizeHost(rawUrl, rawSite) {
  const candidates = [String(rawUrl || "").trim(), String(rawSite || "").trim()];
  for (const c of candidates) {
    if (!c) {
      continue;
    }
    try {
      const u = new URL(/^[a-z]+:\/\//i.test(c) ? c : "https://" + c);
      if (u.hostname) {
        return u.hostname.replace(/^www\./i, "").toLowerCase();
      }
    } catch (_) {}
  }
  return "";
}

function isNeverSaveHost(host) {
  const h = String(host || "").trim().toLowerCase();
  if (!h) {
    return false;
  }
  return neverSaveDomains.some((d) => h === d || h.endsWith("." + d));
}

async function persistNeverSave() {
  try {
    await browser.storage.local.set({ [NEVER_SAVE_KEY]: neverSaveDomains });
  } catch (_) {}
}

function clearPendingCredential() {
  if (pendingExpireTimer) {
    clearTimeout(pendingExpireTimer);
    pendingExpireTimer = null;
  }
  pendingCredential = null;
  updateBadge();
}

function setPendingCredential(entry) {
  if (pendingExpireTimer) {
    clearTimeout(pendingExpireTimer);
    pendingExpireTimer = null;
  }
  pendingCredential = {
    id: "p-" + Date.now() + "-" + Math.random().toString(36).slice(2, 8),
    site: entry.site,
    url: entry.url,
    host: entry.host,
    username: entry.username,
    password: entry.password,
    mode: entry.mode,
    existingId: entry.existingId || "",
    createdAt: Date.now()
  };
  pendingExpireTimer = setTimeout(() => {
    pendingExpireTimer = null;
    pendingCredential = null;
    updateBadge();
  }, PENDING_TTL_MS);
  updateBadge();
  return pendingCredential;
}

function hostsMatch(hostA, hostB) {
  const a = String(hostA || "").trim().toLowerCase();
  const b = String(hostB || "").trim().toLowerCase();
  if (!a || !b) {
    return false;
  }
  return a === b || a.endsWith("." + b) || b.endsWith("." + a);
}

function pendingPublicMeta(vaultStatus) {
  if (!pendingCredential) {
    return null;
  }
  const unlocked = Boolean(vaultStatus && vaultStatus.unlocked);
  const vaultExists = Boolean(vaultStatus && vaultStatus.exists);
  const mode = unlocked
    ? (pendingCredential.existingId ? "update" : "save")
    : (vaultExists ? "vault_locked" : "vault_missing");
  return {
    id: pendingCredential.id,
    site: pendingCredential.site,
    url: pendingCredential.url,
    host: pendingCredential.host,
    username: pendingCredential.username,
    mode,
    existingId: pendingCredential.existingId || "",
    unlocked,
    vaultExists
  };
}

function normalizeCustomProxy(policy) {
  const rawType = String(policy.customProxyType || "none").toLowerCase();
  const host = String(policy.customProxyHost || "").trim();
  const port = Number(policy.customProxyPort || 0);
  if ((rawType === "socks5" || rawType === "http") && host && Number.isInteger(port) && port >= 1 && port <= 65535) {
    return { customProxyType: rawType, customProxyHost: host, customProxyPort: port };
  }
  return { customProxyType: "none", customProxyHost: "", customProxyPort: 0 };
}

function resetVaultPort(reason) {
  vaultPort = null;
  for (const [, p] of vaultPending.entries()) {
    p.reject(new Error(reason || "Vault host disconnected"));
  }
  vaultPending.clear();
}

function ensureVaultPort() {
  if (vaultPort) {
    return vaultPort;
  }
  vaultPort = browser.runtime.connectNative(VAULT_HOST);
  vaultPort.onMessage.addListener((msg) => {
    if (!msg || typeof msg.id !== "string") {
      return;
    }
    const entry = vaultPending.get(msg.id);
    if (!entry) {
      return;
    }
    vaultPending.delete(msg.id);
    if (msg.ok) {
      entry.resolve(msg.data);
    } else {
      entry.reject(new Error(msg.error || "Vault operation failed"));
    }
  });
  vaultPort.onDisconnect.addListener(() => {
    const err = browser.runtime.lastError ? browser.runtime.lastError.message : "Vault host unavailable";
    resetVaultPort(err);
  });
  return vaultPort;
}

function callVaultNative(cmd, payload = {}) {
  return new Promise((resolve, reject) => {
    let port;
    try {
      port = ensureVaultPort();
    } catch (e) {
      reject(e);
      return;
    }
    const id = "v-" + (++vaultReqSeq);
    const timer = setTimeout(() => {
      if (vaultPending.has(id)) {
        vaultPending.delete(id);
        reject(new Error("Vault host timed out"));
      }
    }, 25000);
    vaultPending.set(id, {
      resolve: (data) => {
        clearTimeout(timer);
        resolve(data);
      },
      reject: (err) => {
        clearTimeout(timer);
        reject(err);
      }
    });
    try {
      port.postMessage({ id, cmd, payload });
    } catch (e) {
      clearTimeout(timer);
      vaultPending.delete(id);
      resetVaultPort(e.message);
      reject(e);
    }
  });
}

function callUpdaterNative(cmd, payload = {}) {
  return new Promise((resolve, reject) => {
    let port;
    try {
      port = browser.runtime.connectNative(UPDATER_HOST);
    } catch (e) {
      reject(new Error("Updater host not registered: " + e.message));
      return;
    }
    const id = "u-" + (++updaterReqSeq);
    let settled = false;
    let timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        try { port.disconnect(); } catch (_) {}
        reject(new Error("Updater request timed out"));
      }
    }, 330000);

    port.onMessage.addListener((msg) => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      try { port.disconnect(); } catch (_) {}
      if (msg && msg.ok) {
        resolve(msg.data);
      } else {
        reject(new Error((msg && msg.error) || "Updater failed"));
      }
    });

    port.onDisconnect.addListener(() => {
      if (settled) {
        return;
      }
      settled = true;
      clearTimeout(timer);
      const err = browser.runtime.lastError ? browser.runtime.lastError.message : "Updater host disconnected";
      reject(new Error(err));
    });

    try {
      port.postMessage({ id, cmd, payload });
    } catch (e) {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(e);
      }
    }
  });
}

function currentUpdaterProxy() {
  if (lockedOut) {
    return { type: "lockout", host: "", port: 0 };
  }
  if (currentPolicy.desiredMode === "vpn_tunnel" && currentPolicy.useVpnSocks5) {
    return { type: "socks5", host: "10.64.0.1", port: 1080 };
  }
  const clean = normalizeCustomProxy(currentPolicy);
  if (clean.customProxyType !== "none") {
    return {
      type: clean.customProxyType,
      host: clean.customProxyHost,
      port: clean.customProxyPort
    };
  }
  return { type: "none", host: "", port: 0 };
}

function updateBadge() {
  if (!browser.browserAction) {
    return;
  }
  if (lockedOut) {
    browser.browserAction.setBadgeText({ text: "BLK" });
    browser.browserAction.setBadgeBackgroundColor({ color: "#dc2626" });
    if (browser.browserAction.setBadgeTextColor) {
      browser.browserAction.setBadgeTextColor({ color: "#ffffff" });
    }
  } else if (pendingCredential) {
    browser.browserAction.setBadgeText({ text: "1" });
    browser.browserAction.setBadgeBackgroundColor({ color: "#f4f4f5" });
    if (browser.browserAction.setBadgeTextColor) {
      browser.browserAction.setBadgeTextColor({ color: "#09090b" });
    }
  } else if (effectiveMode === "vpn_tunnel") {
    browser.browserAction.setBadgeText({ text: "VPN" });
    browser.browserAction.setBadgeBackgroundColor({ color: "#f4f4f5" });
    if (browser.browserAction.setBadgeTextColor) {
      browser.browserAction.setBadgeTextColor({ color: "#09090b" });
    }
  } else {
    browser.browserAction.setBadgeText({ text: "" });
  }
}

async function applyEnginePolicy() {
  const cleanProxy = normalizeCustomProxy(currentPolicy);
  currentPolicy = { ...currentPolicy, ...cleanProxy };

  let probe = { state: "disconnected", tunnel_interface: "", tunnel_ip: "", dns_servers: [], reason: "" };
  try {
    probe = await callVaultNative("vpn_probe", {});
  } catch (e) {
    probe = { state: "uncertain", tunnel_interface: "", tunnel_ip: "", dns_servers: [], reason: e.message || "Probe failed" };
  }
  lastVpnProbe = probe;

  let dnsMode = "quad9_doh";
  let proxyType = cleanProxy.customProxyType;
  let proxyHost = cleanProxy.customProxyHost;
  let proxyPort = cleanProxy.customProxyPort;

  if (currentPolicy.desiredMode === "vpn_tunnel") {
    if (probe && probe.state === "connected_vpn") {
      lockedOut = false;
      lockoutReason = "";
      effectiveMode = "vpn_tunnel";
      dnsMode = "vpn_tunnel";
      if (currentPolicy.useVpnSocks5) {
        proxyType = "socks5";
        proxyHost = "10.64.0.1";
        proxyPort = 1080;
      }
    } else {
      lockedOut = true;
      lockoutReason = (probe && probe.reason) || "VPN tunnel inactive — connections blocked fail-closed";
      effectiveMode = "fail_closed";
      dnsMode = "fail_closed";
      proxyType = "lockout";
      proxyHost = "127.0.0.1";
      proxyPort = 1;
    }
  } else {
    lockedOut = false;
    lockoutReason = "";
    effectiveMode = "quad9_doh";
    dnsMode = "quad9_doh";
  }

  if (lastVpnProbe && lastVpnProbe.tunnel_interface && /mullvad/i.test(lastVpnProbe.tunnel_interface)) {
    lastVpnProbe = { ...lastVpnProbe, tunnel_interface: "WireGuard Tunnel" };
  }
  const safePort = Number.isInteger(Number(proxyPort)) && Number(proxyPort) >= 1 && Number(proxyPort) <= 65535
    ? Number(proxyPort)
    : 0;
  if (browser.zerionNetwork && browser.zerionNetwork.applyPolicy) {
    const cfg = {
      dnsMode,
      disableIpv6: Boolean(currentPolicy.disableIpv6),
      proxyType: proxyType || "none",
      proxyHost: String(proxyHost || ""),
      proxyPort: safePort
    };
    lastPosture = await browser.zerionNetwork.applyPolicy(cfg);
  }
  updateBadge();
  return {
    policy: currentPolicy,
    vpnProbe: lastVpnProbe,
    posture: lastPosture,
    effectiveMode,
    lockedOut,
    lockoutReason
  };
}

browser.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (!lockedOut) {
      return {};
    }
    const url = details.url || "";
    if (
      url.startsWith("moz-extension://") ||
      url.startsWith("about:") ||
      url.startsWith("chrome:") ||
      url.startsWith("resource:")
    ) {
      return {};
    }
    if (details.type === "main_frame") {
      const blockedUrl =
        browser.runtime.getURL("blocked.html") +
        "?reason=" +
        encodeURIComponent(lockoutReason || "VPN tunnel inactive") +
        "&url=" +
        encodeURIComponent(url);
      return { redirectUrl: blockedUrl };
    }
    return { cancel: true };
  },
  { urls: ["<all_urls>"] },
  ["blocking"]
);

async function autofillActiveTab(credId) {
  const tabs = await browser.tabs.query({ active: true, currentWindow: true });
  if (!tabs.length) {
    throw new Error("No active tab");
  }
  const secret = await callVaultNative("cred_reveal", { id: credId });
  await browser.tabs.executeScript(tabs[0].id, { file: "content_autofill.js" });
  return browser.tabs.sendMessage(tabs[0].id, {
    type: "zerion_fill_form",
    username: secret.username || "",
    password: secret.password || ""
  });
}

async function runAutoUpdateCycle() {
  if (!browser.zerionNetwork || !browser.zerionNetwork.getAutoUpdatePrefs) {
    return;
  }
  const prefs = await browser.zerionNetwork.getAutoUpdatePrefs();
  if (!prefs.autoCheck) {
    return;
  }
  if (lockedOut) {
    return;
  }
  try {
    const check = await callUpdaterNative("updater_check", { proxy: currentUpdaterProxy() });
    if (check && check.update_available && prefs.autoDownload) {
      await callUpdaterNative("updater_download", { proxy: currentUpdaterProxy(), elevate: false });
    }
  } catch (_) {}
}

const DEFAULT_THEME_CONFIG = {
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
};

function hexRgba(hex, alpha) {
  const clean = /^#[0-9a-fA-F]{6}$/.test(hex || "") ? hex.slice(1) : "0f172a";
  const r = parseInt(clean.slice(0, 2), 16);
  const g = parseInt(clean.slice(2, 4), 16);
  const b = parseInt(clean.slice(4, 6), 16);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

async function applyChromeTheme(cfg) {
  if (!browser.theme) {
    return;
  }
  const c = cfg || DEFAULT_THEME_CONFIG;
  if (!c.chromeCustom && (c.preset === "zerion-dark" || c.preset === "zerion-light")) {
    try {
      await browser.theme.reset();
    } catch (_) {}
    return;
  }
  const isLight = c.mode === "light";
  const frame = c.chromeCustom ? c.chromeFrame : (isLight ? "#dde4ef" : "#090d14");
  const toolbar = c.chromeCustom ? c.chromeToolbar : (isLight ? "#eef2f9" : "#111622");
  const tab = c.chromeCustom ? c.chromeTab : (isLight ? "#ffffff" : "#1b2333");
  const text = c.chromeCustom ? c.chromeText : (isLight ? "#0f172a" : "#f4f6fa");
  const accent = c.accent || (isLight ? "#0f172a" : "#f1f5f9");
  try {
    await browser.theme.update({
      properties: {
        color_scheme: isLight ? "light" : "dark",
        content_color_scheme: isLight ? "light" : "dark"
      },
      colors: {
        frame,
        frame_inactive: frame,
        tab_background_text: hexRgba(text, 0.62),
        tab_selected: tab,
        tab_text: text,
        tab_line: hexRgba(accent, 0.58),
        tab_loading: accent,
        toolbar,
        toolbar_text: text,
        toolbar_field: isLight ? "rgba(255, 255, 255, 0.72)" : "rgba(255, 255, 255, 0.08)",
        toolbar_field_text: text,
        toolbar_field_border: isLight ? "rgba(15, 23, 42, 0.14)" : "rgba(255, 255, 255, 0.16)",
        toolbar_field_border_focus: hexRgba(accent, 0.65),
        toolbar_field_focus: isLight ? "#ffffff" : tab,
        toolbar_field_highlight: hexRgba(accent, 0.24),
        toolbar_field_highlight_text: text,
        toolbar_top_separator: isLight ? "rgba(15, 23, 42, 0.08)" : "rgba(255, 255, 255, 0.08)",
        toolbar_bottom_separator: isLight ? "rgba(15, 23, 42, 0.08)" : "rgba(255, 255, 255, 0.08)",
        toolbar_vertical_separator: isLight ? "rgba(15, 23, 42, 0.10)" : "rgba(255, 255, 255, 0.12)",
        button_background_hover: isLight ? "rgba(15, 23, 42, 0.08)" : "rgba(255, 255, 255, 0.11)",
        button_background_active: isLight ? "rgba(15, 23, 42, 0.14)" : "rgba(255, 255, 255, 0.18)",
        popup: toolbar,
        popup_text: text,
        popup_border: isLight ? "rgba(15, 23, 42, 0.14)" : "rgba(255, 255, 255, 0.16)",
        popup_highlight: hexRgba(accent, 0.18),
        popup_highlight_text: text,
        sidebar: frame,
        sidebar_text: text,
        sidebar_border: isLight ? "rgba(15, 23, 42, 0.10)" : "rgba(255, 255, 255, 0.10)",
        sidebar_highlight: tab,
        sidebar_highlight_text: text,
        ntp_background: c.bg3 || frame,
        ntp_text: text,
        ntp_card_background: tab,
        icons: hexRgba(text, 0.78),
        icons_attention: accent
      }
    });
  } catch (_) {}
}

async function broadcastTheme() {
  let data = { config: DEFAULT_THEME_CONFIG, bgData: "" };
  if (browser.zerionNetwork && browser.zerionNetwork.getThemeConfig) {
    try {
      const res = await browser.zerionNetwork.getThemeConfig();
      if (res && res.config) {
        data = { config: { ...DEFAULT_THEME_CONFIG, ...res.config }, bgData: res.bgData || "" };
      } else if (res && res.bgData) {
        data.bgData = res.bgData;
      }
    } catch (_) {}
  }
  await applyChromeTheme(data.config);
  try {
    browser.runtime.sendMessage({
      type: "zerion_theme_broadcast",
      config: data.config,
      bgData: data.bgData
    }).catch(() => {});
  } catch (_) {}
  try {
    const extBase = browser.runtime.getURL("");
    const tabs = await browser.tabs.query({});
    for (const tab of tabs) {
      if (tab.url && (tab.url.startsWith(extBase) || tab.url === "about:newtab")) {
        browser.tabs.sendMessage(tab.id, {
          type: "zerion_theme_broadcast",
          config: data.config,
          bgData: data.bgData
        }).catch(() => {});
      }
    }
  } catch (_) {}
  return data;
}

if (browser.zerionNetwork && browser.zerionNetwork.onThemeChanged) {
  browser.zerionNetwork.onThemeChanged.addListener(() => {
    broadcastTheme().catch(() => {});
  });
}

async function dispatchRequest(msg, sender) {
  if (!msg || typeof msg.type !== "string") {
    return { ok: false, error: "Invalid message" };
  }
  try {
    if (msg.type === "network_get_state") {
      const data = await applyEnginePolicy();
      return { ok: true, data };
    }
    if (msg.type === "network_set_policy") {
      const incoming = msg.policy || {};
      const merged = { ...currentPolicy, ...incoming };
      const reqType = String(merged.customProxyType || "none").toLowerCase();
      if (reqType === "socks5" || reqType === "http") {
        const clean = normalizeCustomProxy(merged);
        if (clean.customProxyType === "none") {
          return { ok: false, error: "Enter a valid proxy host and port (1-65535)." };
        }
        currentPolicy = { ...merged, ...clean };
      } else {
        currentPolicy = { ...merged, customProxyType: "none", customProxyHost: "", customProxyPort: 0 };
      }
      try { await browser.storage.local.set({ [POLICY_KEY]: currentPolicy }); } catch (_) {}
      const data = await applyEnginePolicy();
      return { ok: true, data };
    }
    if (msg.type === "native") {
      const data = await callVaultNative(msg.cmd, msg.payload || {});
      return { ok: true, data };
    }
    if (msg.type === "cred_capture_candidate") {
      if (sender && typeof sender.frameId === "number" && sender.frameId !== 0) {
        return { ok: true, data: { mode: "ignored" } };
      }
      const p = msg.payload || {};
      const url = (sender && sender.url && /^https?:\/\//i.test(sender.url))
        ? sender.url
        : String(p.url || "").trim();
      const password = typeof p.password === "string" ? p.password : "";
      const username = String(p.username || "").trim();
      if (!password || !/^https?:\/\//i.test(url)) {
        return { ok: true, data: { mode: "ignored" } };
      }
      const host = normalizeHost(url, p.site || "");
      if (!host || isNeverSaveHost(host)) {
        return { ok: true, data: { mode: "ignored" } };
      }
      if (sender && sender.url && /^https?:\/\//i.test(sender.url)) {
        const senderHost = normalizeHost(sender.url, "");
        if (!hostsMatch(host, senderHost)) {
          return { ok: true, data: { mode: "ignored" } };
        }
      }
      const site = host;
      let st = { exists: false, unlocked: false };
      try {
        st = await callVaultNative("vault_status", {});
      } catch (_) {}
      if (st && st.unlocked) {
        let matches = [];
        try {
          matches = await callVaultNative("cred_match_url", { url });
        } catch (_) {}
        const sameUser = Array.isArray(matches)
          ? matches.find((m) => String(m.username || "").trim().toLowerCase() === username.toLowerCase())
          : null;
        if (sameUser) {
          try {
            const secret = await callVaultNative("cred_reveal", { id: sameUser.id });
            if (secret && secret.password === password) {
              return { ok: true, data: { mode: "exists" } };
            }
          } catch (_) {}
          const rec = setPendingCredential({ site, url, host, username, password, mode: "update", existingId: sameUser.id });
          return { ok: true, data: { mode: "update", id: rec.id, site: rec.site, host: rec.host, username: rec.username, vaultExists: true } };
        }
        const rec = setPendingCredential({ site, url, host, username, password, mode: "save", existingId: "" });
        return { ok: true, data: { mode: "save", id: rec.id, site: rec.site, host: rec.host, username: rec.username, vaultExists: true } };
      }
      const vaultExists = Boolean(st && st.exists);
      const lockedMode = vaultExists ? "vault_locked" : "vault_missing";
      const rec = setPendingCredential({ site, url, host, username, password, mode: lockedMode, existingId: "" });
      return { ok: true, data: { mode: lockedMode, id: rec.id, site: rec.site, host: rec.host, username: rec.username, vaultExists } };
    }
    if (msg.type === "cred_match_current_page") {
      if (sender && typeof sender.frameId === "number" && sender.frameId !== 0) {
        return { ok: true, data: { state: "ignored", items: [] } };
      }
      const p = msg.payload || {};
      const pageUrl = (sender && sender.url && /^https?:\/\//i.test(sender.url))
        ? sender.url
        : String(p.url || "").trim();
      if (!/^https?:\/\//i.test(pageUrl)) {
        return { ok: true, data: { state: "ignored", items: [] } };
      }
      let st = { exists: false, unlocked: false };
      try {
        st = await callVaultNative("vault_status", {});
      } catch (_) {}
      if (!st || !st.unlocked) {
        return { ok: true, data: { state: st && st.exists ? "locked" : "missing", items: [] } };
      }
      const list = await callVaultNative("cred_match_url", { url: pageUrl });
      const safeItems = (Array.isArray(list) ? list : []).map((c) => ({
        id: c.id,
        site: c.site || "",
        username: c.username || "",
        has_totp: Boolean(c.has_totp)
      }));
      return { ok: true, data: { state: "matches", items: safeItems } };
    }
    if (msg.type === "cred_fill_by_id") {
      if (!sender || !sender.tab || typeof sender.tab.id !== "number" || sender.frameId !== 0) {
        return { ok: false, error: "Invalid tab context" };
      }
      const pageUrl = sender.url || "";
      if (!/^https?:\/\//i.test(pageUrl)) {
        return { ok: false, error: "Unsupported page" };
      }
      const id = String((msg.payload && msg.payload.id) || "");
      if (!id) {
        return { ok: false, error: "Missing credential id" };
      }
      const matches = await callVaultNative("cred_match_url", { url: pageUrl });
      const matched = Array.isArray(matches) ? matches.find((c) => c.id === id) : null;
      if (!matched) {
        return { ok: false, error: "Domain mismatch" };
      }
      const secret = await callVaultNative("cred_reveal", { id });
      await browser.tabs.sendMessage(sender.tab.id, {
        type: "zerion_fill_form",
        username: secret.username || "",
        password: secret.password || ""
      });
      return { ok: true, data: { filled: true, id, has_totp: Boolean(secret.totp_secret) } };
    }
    if (msg.type === "cred_copy_totp_by_id") {
      if (!sender || !sender.tab || typeof sender.tab.id !== "number" || sender.frameId !== 0) {
        return { ok: false, error: "Invalid tab context" };
      }
      const pageUrl = sender.url || "";
      const id = String((msg.payload && msg.payload.id) || "");
      if (!/^https?:\/\//i.test(pageUrl) || !id) {
        return { ok: false, error: "Invalid request" };
      }
      const matches = await callVaultNative("cred_match_url", { url: pageUrl });
      const matched = Array.isArray(matches) ? matches.find((c) => c.id === id) : null;
      if (!matched) {
        return { ok: false, error: "Domain mismatch" };
      }
      const data = await callVaultNative("cred_copy_secret", { id, field: "totp" });
      return { ok: true, data };
    }
    if (msg.type === "cred_pending_get") {
      if (!pendingCredential) {
        return { ok: true, data: null };
      }
      let st = { exists: false, unlocked: false };
      try {
        st = await callVaultNative("vault_status", {});
      } catch (_) {}
      return { ok: true, data: pendingPublicMeta(st) };
    }
    if (msg.type === "cred_pending_save") {
      if (!pendingCredential) {
        return { ok: false, error: "No pending login" };
      }
      const p = msg.payload || {};
      const finalUser = typeof p.username === "string" ? p.username.trim() : pendingCredential.username;
      let existingId = pendingCredential.existingId || "";
      let preserve = { totp_secret: "", notes: "", category: "General", favorite: false };
      if (!existingId) {
        try {
          const matches = await callVaultNative("cred_match_url", { url: pendingCredential.url });
          const sameUser = Array.isArray(matches)
            ? matches.find((m) => String(m.username || "").trim().toLowerCase() === finalUser.toLowerCase())
            : null;
          if (sameUser) {
            existingId = sameUser.id;
          }
        } catch (_) {}
      }
      if (existingId) {
        try {
          const matches = await callVaultNative("cred_match_url", { url: pendingCredential.url });
          const target = Array.isArray(matches) ? matches.find((m) => m.id === existingId) : null;
          if (target) {
            preserve.category = target.category || "General";
            preserve.favorite = Boolean(target.favorite);
            preserve.notes = target.notes || "";
          }
          const secret = await callVaultNative("cred_reveal", { id: existingId });
          if (secret && secret.totp_secret) {
            preserve.totp_secret = secret.totp_secret;
          }
        } catch (_) {}
      }
      const list = await callVaultNative("cred_save", {
        id: existingId || undefined,
        site: pendingCredential.site,
        url: pendingCredential.url,
        username: finalUser,
        password: pendingCredential.password,
        totp_secret: preserve.totp_secret,
        notes: preserve.notes,
        category: preserve.category,
        favorite: preserve.favorite
      });
      clearPendingCredential();
      return { ok: true, data: { saved: true, list } };
    }
    if (msg.type === "cred_pending_dismiss") {
      clearPendingCredential();
      return { ok: true, data: { dismissed: true } };
    }
    if (msg.type === "cred_never_save") {
      const p = msg.payload || {};
      const host = normalizeHost(p.url || "", p.host || (pendingCredential ? pendingCredential.host : ""));
      if (host && !neverSaveDomains.includes(host)) {
        neverSaveDomains.push(host);
        neverSaveDomains.sort();
        await persistNeverSave();
      }
      if (pendingCredential && host && pendingCredential.host === host) {
        clearPendingCredential();
      }
      return { ok: true, data: [...neverSaveDomains] };
    }
    if (msg.type === "cred_never_list") {
      return { ok: true, data: [...neverSaveDomains] };
    }
    if (msg.type === "cred_never_remove") {
      const host = normalizeHost("", (msg.payload && msg.payload.host) || "");
      neverSaveDomains = neverSaveDomains.filter((d) => d !== host);
      await persistNeverSave();
      return { ok: true, data: [...neverSaveDomains] };
    }
    if (msg.type === "cred_suggest_password") {
      const data = await callVaultNative("cred_generate", {
        length: 24,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
        passphrase_mode: false,
        word_count: 6
      });
      return { ok: true, data };
    }
    if (msg.type === "open_vault_pending") {
      if (browser.zerionNetwork && browser.zerionNetwork.openSettings) {
        const opened = await browser.zerionNetwork.openSettings("vault");
        return { ok: Boolean(opened), data: Boolean(opened) };
      }
      return { ok: false, error: "Could not open Settings" };
    }
    if (msg.type === "default_browser_get") {
      if (browser.zerionNetwork && browser.zerionNetwork.getDefaultBrowserState) {
        const data = await browser.zerionNetwork.getDefaultBrowserState();
        return { ok: true, data };
      }
      return { ok: true, data: { isDefault: false, dismissed: true, canCheck: false } };
    }
    if (msg.type === "default_browser_set") {
      if (browser.zerionNetwork && browser.zerionNetwork.setDefaultBrowser) {
        const data = await browser.zerionNetwork.setDefaultBrowser();
        return { ok: true, data };
      }
      return { ok: false, error: "Unavailable" };
    }
    if (msg.type === "default_browser_dismiss") {
      if (browser.zerionNetwork && browser.zerionNetwork.dismissDefaultBrowserPrompt) {
        const data = await browser.zerionNetwork.dismissDefaultBrowserPrompt();
        return { ok: true, data };
      }
      return { ok: true, data: true };
    }
    if (msg.type === "autofill_active_tab") {
      const data = await autofillActiveTab(msg.id);
      return { ok: true, data };
    }
    if (msg.type === "theme_get") {
      if (browser.zerionNetwork && browser.zerionNetwork.getThemeConfig) {
        const res = await browser.zerionNetwork.getThemeConfig();
        return {
          ok: true,
          data: {
            config: (res && res.config) ? { ...DEFAULT_THEME_CONFIG, ...res.config } : DEFAULT_THEME_CONFIG,
            bgData: (res && res.bgData) || ""
          }
        };
      }
      return { ok: true, data: { config: DEFAULT_THEME_CONFIG, bgData: "" } };
    }
    if (msg.type === "theme_set") {
      if (browser.zerionNetwork && browser.zerionNetwork.setThemeConfig) {
        await browser.zerionNetwork.setThemeConfig(msg.config || DEFAULT_THEME_CONFIG);
      }
      const data = await broadcastTheme();
      return { ok: true, data };
    }
    if (msg.type === "open_settings") {
      let opened = false;
      if (browser.zerionNetwork && browser.zerionNetwork.openSettings) {
        opened = await browser.zerionNetwork.openSettings(msg.section || "");
      }
      if (!opened) {
        return { ok: false, error: "Could not open Settings" };
      }
      return { ok: true, data: true };
    }
    if (msg.type === "updater") {
      if (msg.cmd === "get_prefs") {
        const data = await browser.zerionNetwork.getAutoUpdatePrefs();
        return { ok: true, data };
      }
      if (msg.cmd === "set_prefs") {
        const data = await browser.zerionNetwork.setAutoUpdatePrefs(msg.payload || {});
        return { ok: true, data };
      }
      const payload = { ...(msg.payload || {}), proxy: currentUpdaterProxy() };
      const data = await callUpdaterNative(msg.cmd, payload);
      return { ok: true, data };
    }
    if (msg.type === "newtab_summary") {
      let vault = { exists: false, unlocked: false };
      try {
        vault = await callVaultNative("vault_status", {});
      } catch (_) {}
      let posture = lastPosture;
      if (!posture && browser.zerionNetwork && browser.zerionNetwork.getEnginePosture) {
        try {
          posture = await browser.zerionNetwork.getEnginePosture();
        } catch (_) {}
      }
      let defaultBrowser = { isDefault: false, dismissed: true, canCheck: false };
      if (browser.zerionNetwork && browser.zerionNetwork.getDefaultBrowserState) {
        try {
          defaultBrowser = await browser.zerionNetwork.getDefaultBrowserState();
        } catch (_) {}
      }
      return {
        ok: true,
        data: {
          effectiveMode,
          lockedOut,
          lockoutReason,
          tunnelIp: (lastVpnProbe && lastVpnProbe.tunnel_ip) || "",
          posture,
          vault,
          defaultBrowser,
          pendingCount: pendingCredential ? 1 : 0
        }
      };
    }
    return { ok: false, error: "Unknown request" };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

browser.runtime.onMessage.addListener((msg, sender) => dispatchRequest(msg, sender));

if (browser.zerionNetwork && browser.zerionNetwork.onBridgeRequest) {
  browser.zerionNetwork.onBridgeRequest.addListener(async (req) => {
    const res = await dispatchRequest({
      type: req.type,
      cmd: req.cmd,
      section: req.section || "",
      payload: req.payload
    });
    try {
      await browser.zerionNetwork.replyBridge(req.id, res);
    } catch (_) {}
  });
}

function shouldRedirectToZerionNewTab(url) {
  if (!url) {
    return false;
  }
  return (
    url === "about:newtab" ||
    url === "about:home" ||
    url === "about:privatebrowsing" ||
    url === "about:mullvad-browser"
  );
}

async function navigateToZerionNewTab(tabId) {
  if (browser.zerionNetwork && browser.zerionNetwork.openNewTab) {
    try {
      await browser.zerionNetwork.openNewTab(tabId);
      return;
    } catch (_) {}
  }
  const target = browser.runtime.getURL("newtab.html");
  browser.tabs.update(tabId, { url: target }).catch(() => {});
}

async function replaceEmptyStartupTabs() {
  try {
    const tabs = await browser.tabs.query({});
    for (const t of tabs) {
      const pending = t.pendingUrl || "";
      if (pending && !shouldRedirectToZerionNewTab(pending) && pending !== "about:blank") {
        continue;
      }
      if (shouldRedirectToZerionNewTab(t.url) || t.url === "about:blank") {
        navigateToZerionNewTab(t.id).catch(() => {});
      }
    }
  } catch (_) {}
}

browser.tabs.onCreated.addListener((tab) => {
  const pending = tab.pendingUrl || "";
  const url = tab.url || "";
  if (shouldRedirectToZerionNewTab(pending) || (!pending && shouldRedirectToZerionNewTab(url))) {
    navigateToZerionNewTab(tab.id).catch(() => {});
  }
});

browser.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  const pending = (tab && tab.pendingUrl) || "";
  if (pending && !shouldRedirectToZerionNewTab(pending) && pending !== "about:blank") {
    return;
  }
  if (changeInfo.url && shouldRedirectToZerionNewTab(changeInfo.url)) {
    navigateToZerionNewTab(tabId).catch(() => {});
  }
});

browser.alarms.create("zerion_vpn_guard", { periodInMinutes: 0.25 });
browser.alarms.create("zerion_auto_update", { delayInMinutes: 0.25, periodInMinutes: 360 });
browser.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "zerion_vpn_guard" && currentPolicy.desiredMode === "vpn_tunnel") {
    applyEnginePolicy().catch(() => {});
  }
  if (alarm.name === "zerion_auto_update") {
    runAutoUpdateCycle().catch(() => {});
  }
});

async function pinToolbarWidgets() {
  if (!browser.zerionNetwork || !browser.zerionNetwork.ensureToolbarPinned) {
    return;
  }
  try {
    await browser.zerionNetwork.ensureToolbarPinned();
  } catch (_) {}
}

if (browser.runtime.onInstalled) {
  browser.runtime.onInstalled.addListener(() => {
    pinToolbarWidgets().catch(() => {});
  });
}

if (browser.runtime.onStartup) {
  browser.runtime.onStartup.addListener(() => {
    pinToolbarWidgets().catch(() => {});
  });
}

(async () => {
  await pinToolbarWidgets();
  setTimeout(() => { pinToolbarWidgets().catch(() => {}); }, 1500);
  setTimeout(() => { pinToolbarWidgets().catch(() => {}); }, 5000);
  try {
    const saved = await browser.storage.local.get([POLICY_KEY, NEVER_SAVE_KEY]);
    if (saved && saved[POLICY_KEY]) {
      currentPolicy = { ...DEFAULT_POLICY, ...saved[POLICY_KEY] };
    }
    if (saved && Array.isArray(saved[NEVER_SAVE_KEY])) {
      neverSaveDomains = saved[NEVER_SAVE_KEY]
        .map((x) => normalizeHost("", x))
        .filter(Boolean);
    }
  } catch (_) {}
  try {
    await applyEnginePolicy();
  } catch (_) {}
  try {
    await broadcastTheme();
  } catch (_) {}
  await replaceEmptyStartupTabs();
})();
