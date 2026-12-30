// SPDX-License-Identifier: MIT
"use strict";

(() => {
  let overrideMessages = null;
  let activeLang = "en";

  function detectLang(localeHint) {
    const raw = String(
      localeHint ||
      (typeof browser !== "undefined" && browser.i18n && browser.i18n.getUILanguage
        ? browser.i18n.getUILanguage()
        : navigator.language || "en")
    ).toLowerCase();
    return raw.startsWith("de") ? "de" : "en";
  }

  function t(key, fallback = "") {
    if (overrideMessages && overrideMessages[key] && overrideMessages[key].message) {
      return overrideMessages[key].message;
    }
    try {
      if (typeof browser !== "undefined" && browser.i18n && browser.i18n.getMessage) {
        const val = browser.i18n.getMessage(key);
        if (val) {
          return val;
        }
      }
    } catch (_) {}
    return fallback || key;
  }

  function applyI18n(root = document) {
    if (!root || !root.querySelectorAll) {
      return;
    }
    document.documentElement.lang = activeLang;
    for (const node of root.querySelectorAll("[data-i18n]")) {
      node.textContent = t(node.getAttribute("data-i18n"), node.textContent);
    }
    for (const node of root.querySelectorAll("[data-i18n-placeholder]")) {
      node.setAttribute("placeholder", t(node.getAttribute("data-i18n-placeholder"), node.getAttribute("placeholder") || ""));
    }
    for (const node of root.querySelectorAll("[data-i18n-title]")) {
      const val = t(node.getAttribute("data-i18n-title"), node.getAttribute("title") || "");
      node.setAttribute("title", val);
      node.setAttribute("aria-label", val);
    }
  }

  async function syncLocale(localeHint) {
    const nextLang = detectLang(localeHint);
    activeLang = nextLang;
    try {
      const res = await fetch(browser.runtime.getURL("_locales/" + nextLang + "/messages.json"));
      if (res.ok) {
        overrideMessages = await res.json();
      }
    } catch (_) {}
    applyI18n(document);
    return nextLang;
  }

  activeLang = detectLang();
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", () => applyI18n(document), { once: true });
  } else {
    applyI18n(document);
  }

  window.ZerionI18n = { t, applyI18n, syncLocale, getLang: () => activeLang };
})();
