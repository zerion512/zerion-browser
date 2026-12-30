// SPDX-License-Identifier: MIT
"use strict";

const { t, syncLocale } = window.ZerionI18n;

function looksLikeUrl(raw) {
  const s = raw.trim();
  if (/^https?:\/\//i.test(s) || /^about:/i.test(s)) {
    return s;
  }
  if (/^localhost(:\d{1,5})?(\/.*)?$/i.test(s)) {
    return "http://" + s;
  }
  if (/^\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?(\/.*)?$/.test(s)) {
    return "http://" + s;
  }
  if (!/\s/.test(s) && /^[a-z0-9.-]+\.[a-z]{2,}(:\d{1,5})?(\/.*)?$/i.test(s)) {
    return "https://" + s;
  }
  return null;
}

document.getElementById("searchForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const q = document.getElementById("searchInput").value.trim();
  if (!q) {
    return;
  }
  const direct = looksLikeUrl(q);
  if (direct) {
    window.location.href = direct;
    return;
  }
  try {
    if (browser.search && browser.search.search) {
      await browser.search.search({ query: q, disposition: "CURRENT_TAB" });
      return;
    }
  } catch (_) {}
  window.location.href = "https://duckduckgo.com/?q=" + encodeURIComponent(q);
});

document.addEventListener("keydown", (e) => {
  if (e.key === "/" && document.activeElement !== document.getElementById("searchInput")) {
    e.preventDefault();
    document.getElementById("searchInput").focus();
  }
});

let settingsMsgTimer = null;

function showTransientVaultNotice(text) {
  const vaultText = document.getElementById("vaultSummary");
  if (!vaultText) {
    return;
  }
  const prev = vaultText.textContent;
  vaultText.textContent = text;
  if (settingsMsgTimer) {
    clearTimeout(settingsMsgTimer);
  }
  settingsMsgTimer = setTimeout(() => {
    settingsMsgTimer = null;
    if (vaultText.textContent === text) {
      vaultText.textContent = prev;
    }
  }, 3000);
}

async function openSettings(section) {
  for (let i = 0; i < 3; i++) {
    try {
      const res = await browser.runtime.sendMessage({ type: "open_settings", section });
      if (res && res.ok) {
        return;
      }
    } catch (_) {}
    await new Promise((r) => setTimeout(r, 150));
  }
  showTransientVaultNotice(t("open_settings_failed", "Could not open Settings"));
}

document.getElementById("openVaultTile").addEventListener("click", () => openSettings("vault"));
document.getElementById("vaultDockBtn").addEventListener("click", () => openSettings("vault"));
document.getElementById("openSettingsTile").addEventListener("click", () => openSettings(""));

let sessionDismissedDefault = false;

function applyDefaultBrowserCard(st) {
  const card = document.getElementById("defaultBrowserCard");
  if (!card) {
    return;
  }
  const show = Boolean(st && st.canCheck && !st.isDefault && !st.dismissed && !sessionDismissedDefault);
  card.classList.toggle("hidden", !show);
}

async function refreshDefaultBrowserState() {
  try {
    const res = await browser.runtime.sendMessage({ type: "default_browser_get" });
    if (res && res.ok) {
      applyDefaultBrowserCard(res.data);
    }
  } catch (_) {}
}

const defaultYesBtn = document.getElementById("defaultYesBtn");
const defaultLaterBtn = document.getElementById("defaultLaterBtn");
const defaultNeverBtn = document.getElementById("defaultNeverBtn");

if (defaultYesBtn) {
  defaultYesBtn.addEventListener("click", async () => {
    defaultYesBtn.disabled = true;
    try {
      await browser.runtime.sendMessage({ type: "default_browser_set" });
    } catch (_) {}
    setTimeout(() => {
      defaultYesBtn.disabled = false;
      refreshDefaultBrowserState();
    }, 600);
  });
}

if (defaultLaterBtn) {
  defaultLaterBtn.addEventListener("click", () => {
    sessionDismissedDefault = true;
    applyDefaultBrowserCard(null);
  });
}

if (defaultNeverBtn) {
  defaultNeverBtn.addEventListener("click", async () => {
    sessionDismissedDefault = true;
    applyDefaultBrowserCard(null);
    try {
      await browser.runtime.sendMessage({ type: "default_browser_dismiss" });
    } catch (_) {}
  });
}

document.addEventListener("visibilitychange", () => {
  if (!document.hidden) {
    refreshDefaultBrowserState();
  }
});
window.addEventListener("focus", () => {
  refreshDefaultBrowserState();
});

(async () => {
  try {
    const res = await browser.runtime.sendMessage({ type: "newtab_summary" });
    if (!res || !res.ok) {
      return;
    }
    const d = res.data;
    if (d.posture && d.posture.appLocale) {
      await syncLocale(d.posture.appLocale);
    }
    const netDot = document.getElementById("netDot");
    const netEl = document.getElementById("netSummary");
    if (d.lockedOut) {
      netDot.className = "dot danger";
      netEl.textContent = t("status_blocked", "Blocked");
    } else if (d.effectiveMode === "vpn_tunnel") {
      netDot.className = "dot";
      netEl.textContent = d.tunnelIp ? "VPN " + d.tunnelIp : t("status_vpn_active", "VPN active");
    } else {
      netDot.className = "dot";
      netEl.textContent = t("status_quad9", "Quad9");
    }

    const vaultText = document.getElementById("vaultSummary");
    if (d.vault && d.vault.unlocked) {
      vaultText.textContent = t("vault_open_pill", "Vault open");
    } else {
      vaultText.textContent = d.vault && d.vault.exists
        ? t("vault_locked_pill", "Vault locked")
        : t("vault_ready_pill", "Vault ready");
    }
    applyDefaultBrowserCard(d.defaultBrowser);
  } catch (_) {}
})();
