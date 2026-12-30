// SPDX-License-Identifier: MIT
"use strict";

if (!window.__zerionAutofillInstalled) {
  window.__zerionAutofillInstalled = true;

  const isVisible = (el) => {
    if (!el || el.disabled || el.readOnly) {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0 && el.offsetParent !== null;
  };

  const setInputVal = (el, val) => {
    const proto = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
    if (proto && proto.set) {
      proto.set.call(el, val);
    } else {
      el.value = val;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };

  const getLang = () => {
    try {
      const raw = String(
        (browser.i18n && browser.i18n.getUILanguage ? browser.i18n.getUILanguage() : navigator.language) || "en"
      ).toLowerCase();
      return raw.startsWith("de") ? "de" : "en";
    } catch (_) {
      return "en";
    }
  };

  const tr = (key, en, de) => {
    try {
      if (browser.i18n && browser.i18n.getMessage) {
        const msg = browser.i18n.getMessage(key);
        if (msg) {
          return msg;
        }
      }
    } catch (_) {}
    return getLang() === "de" ? de : en;
  };

  const findUsernameInput = (targetPw, scope) => {
    const root = scope || document;
    const selector = 'input[autocomplete="username"], input[type="email"], input[name*="user" i], input[name*="login" i], input[name*="email" i], input[id*="user" i], input[id*="email" i], input[type="text"]';
    const candidates = Array.from(root.querySelectorAll(selector)).filter(
      (el) => isVisible(el) && el.type !== "password" && el !== targetPw
    );
    if (!candidates.length) {
      return null;
    }
    if (targetPw) {
      const preceding = candidates.filter(
        (el) => Boolean(el.compareDocumentPosition(targetPw) & Node.DOCUMENT_POSITION_FOLLOWING)
      );
      if (preceding.length) {
        return preceding[preceding.length - 1];
      }
    }
    return candidates[0];
  };

  browser.runtime.onMessage.addListener((msg) => {
    if (!msg || msg.type !== "zerion_fill_form") {
      return;
    }
    const pwInputs = Array.from(document.querySelectorAll('input[type="password"]')).filter(isVisible);
    const targetPw = pwInputs.length ? pwInputs[0] : null;
    if (targetPw && typeof msg.password === "string" && msg.password.length > 0) {
      setInputVal(targetPw, msg.password);
    }
    if (typeof msg.username === "string" && msg.username.length > 0) {
      const scope = targetPw && targetPw.form ? targetPw.form : document;
      const chosen = findUsernameInput(targetPw, scope);
      if (chosen) {
        setInputVal(chosen, msg.username);
      }
    }
  });

  if (location.protocol === "http:" || location.protocol === "https:") {
    let promptHost = null;
    let promptTimer = null;
    let suggestHost = null;
    let suggestTarget = null;
    let suggestHideTimer = null;
    let loginMenuHost = null;
    let loginMenuTarget = null;
    let loginMenuHideTimer = null;
    let loginMenuItems = [];
    let loginMenuActiveIdx = -1;
    let lastCaptureSig = "";
    let lastCaptureTs = 0;

    const isDarkPage = () => {
      try {
        return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
      } catch (_) {
        return true;
      }
    };

    const removePrompt = () => {
      if (promptTimer) {
        clearTimeout(promptTimer);
        promptTimer = null;
      }
      if (promptHost) {
        promptHost.remove();
        promptHost = null;
      }
    };

    const makeLockSvg = () => {
      const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      svg.setAttribute("viewBox", "0 0 24 24");
      svg.setAttribute("fill", "none");
      svg.setAttribute("stroke", "currentColor");
      svg.setAttribute("stroke-width", "2");
      svg.setAttribute("stroke-linecap", "round");
      svg.setAttribute("stroke-linejoin", "round");
      const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
      rect.setAttribute("x", "3");
      rect.setAttribute("y", "11");
      rect.setAttribute("width", "18");
      rect.setAttribute("height", "11");
      rect.setAttribute("rx", "2");
      const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
      path.setAttribute("d", "M7 11V7a5 5 0 0 1 10 0v4");
      svg.appendChild(rect);
      svg.appendChild(path);
      return svg;
    };

    const showSavePrompt = (meta) => {
      removePrompt();
      if (!document.documentElement) {
        return;
      }
      const dark = isDarkPage();
      const isLockedState = meta.mode === "vault_locked" || meta.mode === "vault_missing";
      const host = document.createElement("div");
      host.style.cssText = "all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;display:block;pointer-events:auto;";
      const shadow = host.attachShadow({ mode: "closed" });

      const style = document.createElement("style");
      style.textContent = `
        :host { all: initial; }
        .card {
          width: 326px;
          box-sizing: border-box;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI Variable", "Segoe UI", system-ui, sans-serif;
          color: ${dark ? "#f8fafc" : "#0f172a"};
          background: ${dark ? "rgba(17, 22, 33, 0.90)" : "rgba(255, 255, 255, 0.94)"};
          backdrop-filter: blur(22px) saturate(170%);
          -webkit-backdrop-filter: blur(22px) saturate(170%);
          border: 1px solid ${dark ? "rgba(255, 255, 255, 0.16)" : "rgba(15, 23, 42, 0.14)"};
          border-radius: 18px;
          padding: 15px 16px 14px;
          box-shadow:
            inset 0 1px 0 ${dark ? "rgba(255, 255, 255, 0.28)" : "rgba(255, 255, 255, 0.95)"},
            0 18px 46px ${dark ? "rgba(0, 0, 0, 0.48)" : "rgba(15, 23, 42, 0.20)"};
          animation: zIn 200ms cubic-bezier(0.22, 1, 0.36, 1);
        }
        @keyframes zIn {
          from { opacity: 0; transform: translateY(-8px) scale(0.98); }
          to { opacity: 1; transform: translateY(0) scale(1); }
        }
        .head {
          display: flex;
          align-items: flex-start;
          justify-content: space-between;
          gap: 8px;
          margin-bottom: 10px;
        }
        .brand {
          display: flex;
          align-items: center;
          gap: 9px;
          min-width: 0;
        }
        .ico {
          width: 28px;
          height: 28px;
          border-radius: 9px;
          background: ${dark ? "rgba(255, 255, 255, 0.12)" : "rgba(15, 23, 42, 0.08)"};
          display: flex;
          align-items: center;
          justify-content: center;
          flex-shrink: 0;
        }
        .ico svg { width: 14px; height: 14px; }
        .title {
          font-size: 13.5px;
          font-weight: 650;
          letter-spacing: -0.015em;
          line-height: 1.25;
        }
        .sub {
          font-size: 11px;
          color: ${dark ? "rgba(248, 250, 252, 0.62)" : "rgba(15, 23, 42, 0.60)"};
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
          margin-top: 2px;
        }
        .close {
          width: 24px;
          height: 24px;
          border-radius: 999px;
          border: none;
          background: transparent;
          color: ${dark ? "rgba(248, 250, 252, 0.65)" : "rgba(15, 23, 42, 0.58)"};
          cursor: pointer;
          font-size: 16px;
          line-height: 1;
          display: flex;
          align-items: center;
          justify-content: center;
          flex-shrink: 0;
        }
        .close:hover {
          background: ${dark ? "rgba(255, 255, 255, 0.12)" : "rgba(15, 23, 42, 0.08)"};
        }
        .hint {
          font-size: 12px;
          line-height: 1.4;
          padding: 8px 10px;
          border-radius: 10px;
          background: ${dark ? "rgba(255, 255, 255, 0.07)" : "rgba(15, 23, 42, 0.05)"};
          border: 1px solid ${dark ? "rgba(255, 255, 255, 0.10)" : "rgba(15, 23, 42, 0.08)"};
          margin-bottom: 10px;
        }
        .meta {
          display: flex;
          flex-direction: column;
          gap: 7px;
          margin-bottom: 12px;
        }
        .field {
          width: 100%;
          box-sizing: border-box;
          border-radius: 10px;
          border: 1px solid ${dark ? "rgba(255, 255, 255, 0.16)" : "rgba(15, 23, 42, 0.14)"};
          background: ${dark ? "rgba(0, 0, 0, 0.28)" : "rgba(255, 255, 255, 0.85)"};
          color: inherit;
          font: inherit;
          font-size: 12.5px;
          padding: 7px 10px;
        }
        .field:focus {
          outline: none;
          border-color: ${dark ? "rgba(255, 255, 255, 0.45)" : "rgba(15, 23, 42, 0.42)"};
        }
        .dots {
          font-size: 13px;
          letter-spacing: 0.14em;
          color: ${dark ? "rgba(248, 250, 252, 0.72)" : "rgba(15, 23, 42, 0.65)"};
          padding: 2px 3px 0;
        }
        .row {
          display: flex;
          align-items: center;
          gap: 6px;
        }
        .btn {
          border: none;
          border-radius: 999px;
          padding: 7.5px 13px;
          font: inherit;
          font-size: 12px;
          font-weight: 600;
          cursor: pointer;
          transition: opacity 140ms ease, transform 120ms ease;
        }
        .btn:active { transform: scale(0.97); }
        .btn.primary {
          flex: 1;
          background: ${dark ? "rgba(255, 255, 255, 0.92)" : "#0f172a"};
          color: ${dark ? "#090d14" : "#ffffff"};
        }
        .btn.ghost {
          background: ${dark ? "rgba(255, 255, 255, 0.09)" : "rgba(15, 23, 42, 0.07)"};
          color: inherit;
        }
        .btn.text {
          background: transparent;
          color: ${dark ? "rgba(248, 250, 252, 0.60)" : "rgba(15, 23, 42, 0.56)"};
          padding: 7px 8px;
        }
        .btn:hover { opacity: 0.9; }
      `;

      const card = document.createElement("div");
      card.className = "card";

      const head = document.createElement("div");
      head.className = "head";
      const brand = document.createElement("div");
      brand.className = "brand";

      const ico = document.createElement("div");
      ico.className = "ico";
      ico.appendChild(makeLockSvg());

      const textWrap = document.createElement("div");
      textWrap.style.minWidth = "0";
      const title = document.createElement("div");
      title.className = "title";
      title.textContent = meta.mode === "update"
        ? tr("pending_update_title", "Update saved password?", "Gespeichertes Passwort aktualisieren?")
        : tr("pending_save_title", "Do you want to save this password?", "Möchtest du dieses Passwort speichern?");
      const sub = document.createElement("div");
      sub.className = "sub";
      sub.textContent = meta.host || meta.site || location.hostname;
      textWrap.appendChild(title);
      textWrap.appendChild(sub);
      brand.appendChild(ico);
      brand.appendChild(textWrap);

      const closeBtn = document.createElement("button");
      closeBtn.className = "close";
      closeBtn.type = "button";
      closeBtn.textContent = "\u00d7";
      closeBtn.addEventListener("click", () => {
        browser.runtime.sendMessage({ type: "cred_pending_dismiss" }).catch(() => {});
        removePrompt();
      });

      head.appendChild(brand);
      head.appendChild(closeBtn);
      card.appendChild(head);

      if (meta.mode === "vault_missing") {
        const hint = document.createElement("div");
        hint.className = "hint";
        hint.textContent = tr(
          "pending_vault_missing_msg",
          "To save this password, please create a vault first.",
          "Bitte erstelle zuerst einen Tresor, um dieses Passwort zu speichern."
        );
        card.appendChild(hint);
      } else if (meta.mode === "vault_locked") {
        const hint = document.createElement("div");
        hint.className = "hint";
        hint.textContent = tr(
          "pending_vault_locked_msg",
          "To save this password, please open your vault.",
          "Bitte öffne deinen Tresor, um dieses Passwort zu speichern."
        );
        card.appendChild(hint);
      }

      const metaBox = document.createElement("div");
      metaBox.className = "meta";
      const userInput = document.createElement("input");
      userInput.className = "field";
      userInput.type = "text";
      userInput.value = meta.username || "";
      userInput.placeholder = getLang() === "de" ? "Benutzername" : "Username";
      if (isLockedState) {
        userInput.readOnly = true;
      }
      const dots = document.createElement("div");
      dots.className = "dots";
      dots.textContent = "\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
      if (!isLockedState || meta.username) {
        metaBox.appendChild(userInput);
      }
      metaBox.appendChild(dots);
      card.appendChild(metaBox);

      const row = document.createElement("div");
      row.className = "row";

      const primaryBtn = document.createElement("button");
      primaryBtn.className = "btn primary";
      primaryBtn.type = "button";
      if (meta.mode === "vault_missing") {
        primaryBtn.textContent = tr("pending_create_save", "Create Vault", "Tresor erstellen");
        primaryBtn.addEventListener("click", () => {
          browser.runtime.sendMessage({ type: "open_vault_pending" }).catch(() => {});
          removePrompt();
        });
      } else if (meta.mode === "vault_locked") {
        primaryBtn.textContent = tr("pending_unlock_save", "Open Vault", "Tresor öffnen");
        primaryBtn.addEventListener("click", () => {
          browser.runtime.sendMessage({ type: "open_vault_pending" }).catch(() => {});
          removePrompt();
        });
      } else {
        primaryBtn.textContent = meta.mode === "update"
          ? (getLang() === "de" ? "Aktualisieren" : "Update")
          : tr("save", "Save", "Speichern");
        primaryBtn.addEventListener("click", async () => {
          primaryBtn.disabled = true;
          try {
            await browser.runtime.sendMessage({
              type: "cred_pending_save",
              payload: { username: userInput.value.trim() }
            });
          } catch (_) {}
          removePrompt();
        });
      }

      const laterBtn = document.createElement("button");
      laterBtn.className = "btn ghost";
      laterBtn.type = "button";
      laterBtn.textContent = tr("default_browser_later", "Not now", "Jetzt nicht");
      laterBtn.addEventListener("click", () => {
        browser.runtime.sendMessage({ type: "cred_pending_dismiss" }).catch(() => {});
        removePrompt();
      });

      const neverBtn = document.createElement("button");
      neverBtn.className = "btn text";
      neverBtn.type = "button";
      neverBtn.textContent = getLang() === "de" ? "Nie" : "Never";
      neverBtn.addEventListener("click", () => {
        browser.runtime.sendMessage({
          type: "cred_never_save",
          payload: { host: meta.host || location.hostname, url: location.href }
        }).catch(() => {});
        removePrompt();
      });

      row.appendChild(primaryBtn);
      row.appendChild(laterBtn);
      row.appendChild(neverBtn);
      card.appendChild(row);

      shadow.appendChild(style);
      shadow.appendChild(card);
      document.documentElement.appendChild(host);
      promptHost = host;
      promptTimer = setTimeout(removePrompt, 60000);
    };

    const showTotpToast = (credId) => {
      removePrompt();
      if (!document.documentElement) {
        return;
      }
      const dark = isDarkPage();
      const host = document.createElement("div");
      host.style.cssText = "all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;display:block;pointer-events:auto;";
      const shadow = host.attachShadow({ mode: "closed" });
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = tr("copy_2fa", "Copy 2FA", "2FA kopieren");
      btn.style.cssText = `
        font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
        font-size:12.5px;font-weight:650;padding:10px 16px;border-radius:999px;cursor:pointer;
        color:${dark ? "#f8fafc" : "#0f172a"};
        background:${dark ? "rgba(17,22,33,0.92)" : "rgba(255,255,255,0.95)"};
        border:1px solid ${dark ? "rgba(255,255,255,0.22)" : "rgba(15,23,42,0.16)"};
        box-shadow:0 12px 30px rgba(0,0,0,0.24);
      `;
      btn.addEventListener("click", async () => {
        try {
          await browser.runtime.sendMessage({ type: "cred_copy_totp_by_id", payload: { id: credId } });
          btn.textContent = tr("totp_copied", "2FA copied", "2FA kopiert");
          setTimeout(removePrompt, 1200);
        } catch (_) {
          removePrompt();
        }
      });
      shadow.appendChild(btn);
      document.documentElement.appendChild(host);
      promptHost = host;
      promptTimer = setTimeout(removePrompt, 10000);
    };

    const captureFromPassword = (pwEl) => {
      if (!pwEl || !pwEl.value) {
        return;
      }
      hideLoginMenu();
      const password = pwEl.value;
      const scope = pwEl.form || document;
      const userEl = findUsernameInput(pwEl, scope);
      const username = userEl && userEl.value ? userEl.value.trim() : "";
      const host = location.hostname.replace(/^www\./i, "").toLowerCase();
      const sig = host + "|" + username + "|" + password.length;
      const now = Date.now();
      if (sig === lastCaptureSig && now - lastCaptureTs < 5000) {
        return;
      }
      lastCaptureSig = sig;
      lastCaptureTs = now;
      browser.runtime.sendMessage({
        type: "cred_capture_candidate",
        payload: {
          url: location.href,
          site: host,
          username,
          password
        }
      }).then((res) => {
        if (
          res &&
          res.ok &&
          res.data &&
          (res.data.mode === "save" ||
            res.data.mode === "update" ||
            res.data.mode === "vault_locked" ||
            res.data.mode === "vault_missing")
        ) {
          showSavePrompt(res.data);
        }
      }).catch(() => {});
    };

    const findActivePassword = (scope) => {
      const root = scope || document;
      const list = Array.from(root.querySelectorAll('input[type="password"]')).filter(
        (el) => isVisible(el) && el.value && el.value.length > 0
      );
      return list.length ? list[list.length - 1] : null;
    };

    const hasVisibleLoginPassword = () => {
      return Array.from(document.querySelectorAll('input[type="password"]')).some(
        (el) => isVisible(el) && String(el.getAttribute("autocomplete") || "").toLowerCase() !== "new-password"
      );
    };

    const isLoginCandidateInput = (el) => {
      if (!el || el.tagName !== "INPUT" || el.disabled || el.readOnly) {
        return false;
      }
      const ac = String(el.getAttribute("autocomplete") || "").toLowerCase();
      if (ac === "new-password") {
        return false;
      }
      if (el.type === "password" || el.type === "email" || ac === "username" || ac === "current-password") {
        return true;
      }
      if (el.type === "text") {
        const hint = (el.name || "") + " " + (el.id || "");
        if (/user|login|email|account/i.test(hint) && hasVisibleLoginPassword()) {
          return true;
        }
      }
      return false;
    };

    const hideLoginMenu = () => {
      if (loginMenuHideTimer) {
        clearTimeout(loginMenuHideTimer);
        loginMenuHideTimer = null;
      }
      if (loginMenuHost) {
        loginMenuHost.remove();
        loginMenuHost = null;
      }
      loginMenuTarget = null;
      loginMenuItems = [];
      loginMenuActiveIdx = -1;
    };

    const positionLoginMenu = (el) => {
      if (!loginMenuHost || !el) {
        return;
      }
      const rect = el.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) {
        hideLoginMenu();
        return;
      }
      const w = Math.max(240, Math.min(340, Math.round(rect.width)));
      loginMenuHost.style.top = Math.max(4, Math.round(rect.bottom + 5)) + "px";
      loginMenuHost.style.left = Math.max(4, Math.min(window.innerWidth - w - 8, Math.round(rect.left))) + "px";
      loginMenuHost.style.width = w + "px";
    };

    const showLoginMenu = (input, state, items) => {
      hideLoginMenu();
      if (!document.documentElement) {
        return;
      }
      const dark = isDarkPage();
      const host = document.createElement("div");
      host.style.cssText = "all:initial;position:fixed;z-index:2147483646;display:block;pointer-events:auto;";
      const shadow = host.attachShadow({ mode: "closed" });

      const style = document.createElement("style");
      style.textContent = `
        :host { all: initial; }
        .menu {
          box-sizing: border-box;
          width: 100%;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI Variable", "Segoe UI", system-ui, sans-serif;
          color: ${dark ? "#f8fafc" : "#0f172a"};
          background: ${dark ? "rgba(17, 22, 33, 0.97)" : "rgba(255, 255, 255, 0.99)"};
          backdrop-filter: blur(20px) saturate(165%);
          border: 1px solid ${dark ? "rgba(255, 255, 255, 0.16)" : "rgba(15, 23, 42, 0.14)"};
          border-radius: 14px;
          padding: 5px;
          box-shadow: 0 14px 36px ${dark ? "rgba(0, 0, 0, 0.45)" : "rgba(15, 23, 42, 0.16)"};
          max-height: 220px;
          overflow-y: auto;
        }
        .hdr {
          font-size: 10px;
          font-weight: 650;
          letter-spacing: 0.04em;
          text-transform: uppercase;
          color: ${dark ? "rgba(248, 250, 252, 0.50)" : "rgba(15, 23, 42, 0.50)"};
          padding: 4px 8px 3px;
        }
        .item {
          display: flex;
          align-items: center;
          gap: 9px;
          width: 100%;
          box-sizing: border-box;
          border: none;
          border-radius: 10px;
          background: transparent;
          color: inherit;
          text-align: left;
          padding: 7px 9px;
          cursor: pointer;
          font: inherit;
        }
        .item:hover, .item.active {
          background: ${dark ? "rgba(255, 255, 255, 0.12)" : "rgba(15, 23, 42, 0.08)"};
        }
        .av {
          width: 26px;
          height: 26px;
          border-radius: 8px;
          background: ${dark ? "rgba(255, 255, 255, 0.14)" : "rgba(15, 23, 42, 0.09)"};
          display: flex;
          align-items: center;
          justify-content: center;
          font-size: 11px;
          font-weight: 700;
          flex-shrink: 0;
          text-transform: uppercase;
        }
        .av svg { width: 13px; height: 13px; }
        .copy { min-width: 0; flex: 1; }
        .u {
          font-size: 12.5px;
          font-weight: 600;
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
        }
        .s {
          font-size: 10.5px;
          color: ${dark ? "rgba(248, 250, 252, 0.58)" : "rgba(15, 23, 42, 0.56)"};
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
        }
        .tag {
          font-size: 10px;
          font-weight: 650;
          padding: 2px 6px;
          border-radius: 999px;
          background: ${dark ? "rgba(255, 255, 255, 0.14)" : "rgba(15, 23, 42, 0.09)"};
          flex-shrink: 0;
        }
      `;

      const menu = document.createElement("div");
      menu.className = "menu";
      const hdr = document.createElement("div");
      hdr.className = "hdr";
      hdr.textContent = "Zerion Vault";
      menu.appendChild(hdr);

      const renderedButtons = [];
      if (state === "matches") {
        for (const item of items) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "item";
          const av = document.createElement("div");
          av.className = "av";
          av.textContent = (item.username || item.site || "?").charAt(0);
          const copy = document.createElement("div");
          copy.className = "copy";
          const u = document.createElement("div");
          u.className = "u";
          u.textContent = item.username || item.site;
          const s = document.createElement("div");
          s.className = "s";
          s.textContent = item.site;
          copy.appendChild(u);
          copy.appendChild(s);
          btn.appendChild(av);
          btn.appendChild(copy);
          if (item.has_totp) {
            const tag = document.createElement("span");
            tag.className = "tag";
            tag.textContent = "2FA";
            btn.appendChild(tag);
          }
          btn.addEventListener("mousedown", (e) => e.preventDefault());
          btn.addEventListener("click", async () => {
            hideLoginMenu();
            try {
              const res = await browser.runtime.sendMessage({
                type: "cred_fill_by_id",
                payload: { id: item.id }
              });
              if (res && res.ok && res.data && res.data.has_totp) {
                showTotpToast(item.id);
              }
            } catch (_) {}
          });
          menu.appendChild(btn);
          renderedButtons.push({ btn, id: item.id });
        }
      } else {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "item";
        const av = document.createElement("div");
        av.className = "av";
        av.appendChild(makeLockSvg());
        const copy = document.createElement("div");
        copy.className = "copy";
        const u = document.createElement("div");
        u.className = "u";
        u.textContent = state === "missing"
          ? tr("suggest_create_vault", "Create Zerion Vault", "Zerion-Tresor erstellen")
          : tr("suggest_open_vault", "Open Zerion Vault", "Zerion-Tresor öffnen");
        const s = document.createElement("div");
        s.className = "s";
        s.textContent = location.hostname.replace(/^www\./i, "");
        copy.appendChild(u);
        copy.appendChild(s);
        btn.appendChild(av);
        btn.appendChild(copy);
        btn.addEventListener("mousedown", (e) => e.preventDefault());
        btn.addEventListener("click", () => {
          hideLoginMenu();
          browser.runtime.sendMessage({ type: "open_vault_pending" }).catch(() => {});
        });
        menu.appendChild(btn);
        renderedButtons.push({ btn, openVault: true });
      }

      shadow.appendChild(style);
      shadow.appendChild(menu);
      document.documentElement.appendChild(host);
      loginMenuHost = host;
      loginMenuTarget = input;
      loginMenuItems = renderedButtons;
      loginMenuActiveIdx = -1;
      positionLoginMenu(input);
    };

    const queryLoginSuggestions = (input) => {
      browser.runtime.sendMessage({
        type: "cred_match_current_page",
        payload: { url: location.href }
      }).then((res) => {
        if (document.activeElement !== input || !res || !res.ok || !res.data) {
          return;
        }
        const d = res.data;
        if (d.state === "matches" && Array.isArray(d.items) && d.items.length > 0) {
          showLoginMenu(input, "matches", d.items);
        } else if ((d.state === "locked" || d.state === "missing") && hasVisibleLoginPassword()) {
          showLoginMenu(input, d.state, []);
        } else {
          hideLoginMenu();
        }
      }).catch(() => {});
    };

    document.addEventListener("submit", (e) => {
      const form = e.target && e.target.tagName === "FORM" ? e.target : null;
      const pw = findActivePassword(form || document);
      if (pw) {
        captureFromPassword(pw);
      }
    }, true);

    const SUBMIT_TEXT_RE = /\b(sign\s?up|create|register|log\s?in|sign\s?in|login|continue|next|submit|save|registrieren|anmelden|erstellen|weiter|speichern|konto)\b/i;

    document.addEventListener("click", (e) => {
      const target = e.target && e.target.closest ? e.target.closest('button, input[type="submit"], input[type="button"]') : null;
      if (!target) {
        return;
      }
      const type = String(target.getAttribute("type") || "").toLowerCase();
      const label = String(target.textContent || target.value || target.getAttribute("aria-label") || "");
      if (type !== "submit" && !SUBMIT_TEXT_RE.test(label)) {
        return;
      }
      const scope = target.form || document;
      const pw = findActivePassword(scope) || findActivePassword(document);
      if (pw) {
        captureFromPassword(pw);
      }
    }, true);

    document.addEventListener("keydown", (e) => {
      if (loginMenuHost && loginMenuItems.length > 0 && e.target === loginMenuTarget) {
        if (e.key === "ArrowDown") {
          e.preventDefault();
          loginMenuActiveIdx = (loginMenuActiveIdx + 1) % loginMenuItems.length;
          loginMenuItems.forEach((it, idx) => it.btn.classList.toggle("active", idx === loginMenuActiveIdx));
          return;
        }
        if (e.key === "ArrowUp") {
          e.preventDefault();
          loginMenuActiveIdx = (loginMenuActiveIdx - 1 + loginMenuItems.length) % loginMenuItems.length;
          loginMenuItems.forEach((it, idx) => it.btn.classList.toggle("active", idx === loginMenuActiveIdx));
          return;
        }
        if (e.key === "Escape") {
          hideLoginMenu();
          return;
        }
        if (e.key === "Enter" && loginMenuActiveIdx >= 0) {
          e.preventDefault();
          loginMenuItems[loginMenuActiveIdx].btn.click();
          return;
        }
      }
      if (e.key !== "Enter") {
        return;
      }
      const el = e.target;
      if (el && el.tagName === "INPUT" && el.type === "password" && el.value) {
        captureFromPassword(el);
      }
    }, true);

    const hideSuggest = () => {
      if (suggestHideTimer) {
        clearTimeout(suggestHideTimer);
        suggestHideTimer = null;
      }
      if (suggestHost) {
        suggestHost.remove();
        suggestHost = null;
      }
      suggestTarget = null;
    };

    const positionSuggest = (el) => {
      if (!suggestHost || !el) {
        return;
      }
      const rect = el.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) {
        hideSuggest();
        return;
      }
      suggestHost.style.top = Math.max(4, Math.round(rect.bottom + 6)) + "px";
      suggestHost.style.left = Math.max(4, Math.round(rect.left)) + "px";
    };

    const showSuggestPill = (input) => {
      if (suggestTarget === input && suggestHost) {
        positionSuggest(input);
        return;
      }
      hideSuggest();
      suggestTarget = input;
      const dark = isDarkPage();
      const host = document.createElement("div");
      host.style.cssText = "all:initial;position:fixed;z-index:2147483646;display:block;pointer-events:auto;";
      const shadow = host.attachShadow({ mode: "closed" });
      const btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = getLang() === "de" ? "Starkes Passwort erstellen" : "Generate strong password";
      btn.style.cssText = `
        font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;
        font-size:12px;font-weight:600;
        padding:7px 13px;border-radius:999px;cursor:pointer;
        color:${dark ? "#f8fafc" : "#0f172a"};
        background:${dark ? "rgba(17,22,33,0.90)" : "rgba(255,255,255,0.94)"};
        border:1px solid ${dark ? "rgba(255,255,255,0.20)" : "rgba(15,23,42,0.16)"};
        backdrop-filter:blur(16px);
        box-shadow:0 8px 24px ${dark ? "rgba(0,0,0,0.40)" : "rgba(15,23,42,0.14)"};
      `;
      btn.addEventListener("mousedown", (e) => e.preventDefault());
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          const res = await browser.runtime.sendMessage({ type: "cred_suggest_password" });
          if (res && res.ok && res.data && res.data.value) {
            const val = res.data.value;
            setInputVal(input, val);
            const scope = input.form || document;
            const allPw = Array.from(scope.querySelectorAll('input[type="password"]')).filter(isVisible);
            const idx = allPw.indexOf(input);
            if (idx >= 0 && idx + 1 < allPw.length && !allPw[idx + 1].value) {
              setInputVal(allPw[idx + 1], val);
            }
            btn.textContent = getLang() === "de" ? "Eingefügt" : "Filled";
            setTimeout(hideSuggest, 900);
            return;
          }
        } catch (_) {}
        hideSuggest();
      });
      shadow.appendChild(btn);
      document.documentElement.appendChild(host);
      suggestHost = host;
      positionSuggest(input);
    };

    document.addEventListener("focusin", (e) => {
      const el = e.target;
      if (
        el &&
        el.tagName === "INPUT" &&
        el.type === "password" &&
        String(el.getAttribute("autocomplete") || "").toLowerCase() === "new-password" &&
        !el.value
      ) {
        if (suggestHideTimer) {
          clearTimeout(suggestHideTimer);
          suggestHideTimer = null;
        }
        hideLoginMenu();
        showSuggestPill(el);
        return;
      }
      if (isLoginCandidateInput(el)) {
        if (loginMenuHideTimer) {
          clearTimeout(loginMenuHideTimer);
          loginMenuHideTimer = null;
        }
        queryLoginSuggestions(el);
      }
    }, true);

    document.addEventListener("input", (e) => {
      if (suggestTarget && e.target === suggestTarget && suggestTarget.value) {
        hideSuggest();
      }
    }, true);

    document.addEventListener("focusout", (e) => {
      if (suggestTarget && e.target === suggestTarget) {
        suggestHideTimer = setTimeout(hideSuggest, 180);
      }
      if (loginMenuTarget && e.target === loginMenuTarget) {
        loginMenuHideTimer = setTimeout(hideLoginMenu, 180);
      }
    }, true);

    window.addEventListener("scroll", () => {
      if (suggestTarget) {
        positionSuggest(suggestTarget);
      }
      if (loginMenuTarget) {
        positionLoginMenu(loginMenuTarget);
      }
    }, true);

    window.addEventListener("resize", () => {
      if (suggestTarget) {
        positionSuggest(suggestTarget);
      }
      if (loginMenuTarget) {
        positionLoginMenu(loginMenuTarget);
      }
    });
  }
}
