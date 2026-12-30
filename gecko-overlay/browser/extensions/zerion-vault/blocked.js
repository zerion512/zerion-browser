// SPDX-License-Identifier: MIT
"use strict";

const { t, syncLocale } = window.ZerionI18n;

const params = new URLSearchParams(window.location.search);
const hasCustomReason = Boolean(params.get("reason"));
const rawReason = params.get("reason") || "";
const rawUrl = params.get("url") || "";

function safeHttpUrl(candidate) {
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol === "http:" || parsed.protocol === "https:") {
      return parsed.href;
    }
  } catch (_) {}
  return "";
}

const targetUrl = safeHttpUrl(rawUrl);

document.getElementById("reasonText").textContent = hasCustomReason
  ? rawReason
  : t("blocked_default", "No VPN tunnel active.");

const urlEl = document.getElementById("urlText");
if (targetUrl) {
  urlEl.textContent = targetUrl;
  urlEl.classList.remove("hidden");
}

function setMsg(text, kind) {
  const m = document.getElementById("blockMsg");
  m.textContent = text;
  m.className = kind ? "msg " + kind : "msg";
}

function navigateBackOrHome() {
  if (targetUrl) {
    window.location.href = targetUrl;
  } else {
    window.location.href = browser.runtime.getURL("newtab.html");
  }
}

document.getElementById("retryVpnBtn").addEventListener("click", async () => {
  const btn = document.getElementById("retryVpnBtn");
  btn.disabled = true;
  try {
    const res = await browser.runtime.sendMessage({ type: "network_get_state" });
    if (res && res.ok && !res.data.lockedOut) {
      navigateBackOrHome();
    } else {
      setMsg((res && res.data && res.data.lockoutReason) || t("still_blocked", "Still blocked"), "err");
    }
  } catch (e) {
    setMsg(e.message || t("retry_failed", "Retry failed"), "err");
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("switchQuad9Btn").addEventListener("click", async () => {
  const btn = document.getElementById("switchQuad9Btn");
  btn.disabled = true;
  try {
    const res = await browser.runtime.sendMessage({
      type: "network_set_policy",
      policy: { desiredMode: "quad9_doh", useVpnSocks5: false }
    });
    if (res && res.ok && !res.data.lockedOut) {
      navigateBackOrHome();
    } else {
      setMsg((res && res.error) || t("switch_failed", "Switch failed"), "err");
    }
  } catch (e) {
    setMsg(e.message || t("switch_failed", "Switch failed"), "err");
  } finally {
    btn.disabled = false;
  }
});

(async () => {
  try {
    const res = await browser.runtime.sendMessage({ type: "newtab_summary" });
    if (res && res.ok && res.data && res.data.posture && res.data.posture.appLocale) {
      await syncLocale(res.data.posture.appLocale);
      if (!hasCustomReason) {
        document.getElementById("reasonText").textContent = t("blocked_default", "No VPN tunnel active.");
      }
    }
  } catch (_) {}
})();
